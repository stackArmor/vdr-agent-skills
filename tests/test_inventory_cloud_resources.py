# tests/test_inventory_cloud_resources.py
import importlib.util
import json
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SKILL = REPO_ROOT / "skills" / "generate-cloud-vdr-config"


def load_script(stem):
    path = SKILL / "scripts" / f"{stem}.py"
    spec = importlib.util.spec_from_file_location(stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def fake_runner(responses):
    """responses: list of (subcommand-match, payload). Raises on no match."""
    calls = []

    def run(args):
        calls.append(args)
        joined = " ".join(args)
        for needle, payload in responses:
            if needle in joined:
                return payload if isinstance(payload, str) else json.dumps(payload)
        raise RuntimeError("unexpected command: " + joined)

    run.calls = calls
    return run


class PatternMatchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_script("inventory_cloud_resources")
        cls.patterns = cls.mod.load_patterns(
            SKILL / "references" / "managed-resource-patterns.json")

    def test_name_glob_match(self):
        resource = {"type": "storage.googleapis.com/Bucket",
                    "identifier": "gcf-sources-42-us-central1", "tags": {}}
        self.assertIn("gcp-cloudfunctions-staging",
                      self.mod.match_patterns(resource, [p for p in self.patterns
                                                          if p["provider"] == "gcp"]))

    def test_marker_tag_match_any_type(self):
        resource = {"type": "AWS::EC2::Instance", "identifier": "i-0abc",
                    "tags": {"aws:cloudformation:stack-name": "web"}}
        aws = [p for p in self.patterns if p["provider"] == "aws"]
        self.assertEqual(["aws-cloudformation-managed"],
                         self.mod.match_patterns(resource, aws))

    def test_no_match(self):
        resource = {"type": "storage.googleapis.com/Bucket",
                    "identifier": "acme-prod-customer-data", "tags": {}}
        gcp = [p for p in self.patterns if p["provider"] == "gcp"]
        self.assertEqual([], self.mod.match_patterns(resource, gcp))


class DecodeVdrTagTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_script("inventory_cloud_resources")

    def test_gcp_encoded_trace_decodes(self):
        tags = {"vdr_fedramp_io_security_impact_profile":
                "service-content__disposable-state__deferrable-work",
                "env": "prod"}
        self.assertEqual(
            {"vdr.fedramp.io/security-impact-profile":
             "service-content.disposable-state.deferrable-work"},
            self.mod.decode_vdr_tags("gcp", tags))

    def test_gcp_direct_vector_and_class_decode(self):
        tags = {"vdr_fedramp_io_security_impact_profile": "cr-l_ir-l_ar-l",
                "vdr_fedramp_io_class": "c",
                "vdr_fedramp_io_multi_agency": "false"}
        decoded = self.mod.decode_vdr_tags("gcp", tags)
        self.assertEqual("cr-l_ir-l_ar-l",
                         decoded["vdr.fedramp.io/security-impact-profile"])
        self.assertEqual("C", decoded["vdr.fedramp.io/class"])
        self.assertEqual("false", decoded["vdr.fedramp.io/multi-agency"])

    def test_aws_canonical_passthrough(self):
        tags = {"vdr.fedramp.io/multi-agency": "true", "Name": "web-1"}
        self.assertEqual({"vdr.fedramp.io/multi-agency": "true"},
                         self.mod.decode_vdr_tags("aws", tags))


class GcpInventoryTests(unittest.TestCase):
    def test_gke_infrastructure_identity_labels_and_admission_metadata(self):
        cluster_uri = "//container.googleapis.com/projects/p/locations/us-east4/clusters/prod"
        cluster = self.mod._map_asset({
            "assetType": "container.googleapis.com/Cluster", "name": cluster_uri,
            "resource": {"location": "us-east4", "data": {
                "resourceLabels": {"vdr_fedramp_io_security_impact_profile": "cr-m_ir-h_ar-h"},
                "network": "projects/p/global/networks/prod", "subnetwork": "prod-nodes",
                "binaryAuthorization": {"evaluationMode": "PROJECT_SINGLETON_POLICY_ENFORCE", "ignored": "DO-NOT-STORE"},
            }},
        }, [], "p")
        self.assertEqual("prod", cluster["identifier"])
        self.assertEqual("prod-nodes", cluster["subnet"])
        self.assertEqual("cr-m_ir-h_ar-h", cluster["vdrTags"]["vdr.fedramp.io/security-impact-profile"])
        self.assertNotIn("DO-NOT-STORE", json.dumps(cluster))
        self.assertFalse(cluster["metadata"]["binaryAuthorizationCoverageVerified"])
        pools = [self.mod._map_asset({
            "assetType": "container.googleapis.com/NodePool",
            "name": cluster_uri.replace("/prod", "/" + name) + "/nodePools/default",
            "resource": {"data": {"config": {"serviceAccount": "worker@p.iam.gserviceaccount.com", "metadata": {"token": "DO-NOT-STORE"}}}},
        }, [], "p") for name in ("a", "b")]
        self.assertNotEqual(pools[0]["identifier"], pools[1]["identifier"])
        self.assertNotIn("DO-NOT-STORE", json.dumps(pools))
        policy = self.mod._map_asset({
            "assetType": "binaryauthorization.googleapis.com/Policy",
            "name": "//binaryauthorization.googleapis.com/projects/p/policy",
            "resource": {"data": {
                "defaultAdmissionRule": {"evaluationMode": "REQUIRE_ATTESTATION", "enforcementMode": "ENFORCED_BLOCK_AND_AUDIT_LOG"},
                "kubernetesNamespaceAdmissionRules": {"legacy-vendor": {"evaluationMode": "ALWAYS_ALLOW"}},
                "privateKeyData": "DO-NOT-STORE",
            }},
        }, [], "p")
        self.assertEqual("projects/p/policy", policy["identifier"])
        self.assertEqual("ALWAYS_ALLOW", policy["metadata"]["kubernetesNamespaceAdmissionRules"]["legacy-vendor"]["evaluationMode"])
        self.assertNotIn("DO-NOT-STORE", json.dumps(policy))

    def test_control_identifiers_and_redaction(self):
        sa = {"assetType": "iam.googleapis.com/ServiceAccount", "name": "//iam.googleapis.com/projects/p/serviceAccounts/123", "resource": {"data": {"email": "worker@p.iam.gserviceaccount.com", "privateKeyData": "DO-NOT-STORE"}}}
        mapped = self.mod._map_asset(sa, [], "p")
        self.assertEqual("worker@p.iam.gserviceaccount.com", mapped["identifier"])
        self.assertNotIn("DO-NOT-STORE", json.dumps(mapped))
        for region in ("us-east4", "us-central1"):
            key = self.mod._map_asset({"assetType": "cloudkms.googleapis.com/CryptoKey", "name": "//cloudkms.googleapis.com/projects/p/locations/%s/keyRings/r/cryptoKeys/default" % region}, [], "p")
            self.assertIn(region, key["identifier"])

    def test_binding_identity_and_condition(self):
        control = load_script("gcp_control_assets")
        policy = {"name": "//cloudresourcemanager.googleapis.com/projects/123", "iamPolicy": {"bindings": [{"role": "roles/viewer", "members": ["user:a"], "condition": {"expression": "true"}}]}}
        first = control.binding_assets(policy)[0]
        policy["iamPolicy"]["bindings"][0]["condition"]["expression"] = "false"
        self.assertNotEqual(first["name"], control.binding_assets(policy)[0]["name"])
        self.assertTrue(self.mod._map_asset(first, [], "p")["identifier"].startswith("binding-"))

    @classmethod
    def setUpClass(cls):
        cls.mod = load_script("inventory_cloud_resources")
        cls.patterns = cls.mod.load_patterns(
            SKILL / "references" / "managed-resource-patterns.json")

    def asset(self, asset_type, name, location="us-central1", labels=None,
              network=None):
        resource = {"data": {"labels": labels or {}}, "location": location}
        if network:
            resource["data"]["networkInterfaces"] = [
                {"network": network, "subnetwork": network + "/sub"}]
        return {"assetType": asset_type,
                "name": "//x/" + name,
                "resource": resource}

    def test_asset_api_inventory(self):
        runner = fake_runner([
            ("auth list", [{"account": "ops@acme.example", "status": "ACTIVE"}]),
            ("asset list", [
                self.asset("storage.googleapis.com/Bucket",
                           "projects/_/buckets/gcf-sources-42-uc1"),
                self.asset("compute.googleapis.com/Instance",
                           "projects/acme/zones/us-central1-a/instances/web-1",
                           labels={"env": "prod"},
                           network=".../networks/prod-vpc"),
            ]),
        ])
        scope = self.mod.inventory_gcp("acme-prod", self.patterns, runner=runner)
        self.assertEqual("gcp", scope["provider"])
        self.assertEqual("acme-prod", scope["project"])
        self.assertEqual("asset-api", scope["provenance"]["inventorySource"])
        self.assertEqual(2, len(scope["resources"]))
        bucket = scope["resources"][0]
        self.assertEqual("gcf-sources-42-uc1", bucket["identifier"])
        self.assertEqual(["gcp-cloudfunctions-staging"], bucket["builtinPatterns"])
        vm = scope["resources"][1]
        self.assertEqual("web-1", vm["identifier"])
        self.assertEqual("prod-vpc", vm["network"])
        # every gcloud call pins the reviewed project
        for call in runner.calls:
            if "asset list" in " ".join(call):
                self.assertIn("--project", call)
                self.assertIn("acme-prod", call)

    def test_fallback_records_degraded_warning(self):
        runner = fake_runner([
            ("auth list", [{"account": "ops@acme.example", "status": "ACTIVE"}]),
            ("storage buckets list", [{"name": "acme-data", "location": "US",
                                        "labels": {}}]),
            ("sql instances list", []),
            ("compute instances list", []),
            ("bq ", []),
            ("run services list", [{"metadata": {"name": "web-svc", "labels": {"env": "prod"}}}]),
            ("run jobs list", [{"metadata": {"name": "batch-job", "labels": {"env": "prod"}}}]),
            ("functions list", [{"name": "projects/acme/locations/us-central1/functions/api-fn", "labels": {}}]),
            ("pubsub topics list", []),
            ("pubsub subscriptions list", []),
            ("alloydb clusters list", []),
            ("alloydb instances list", []),
        ])
        scope = self.mod.inventory_gcp("acme-prod", self.patterns,
                                       runner=runner, use_asset_api=False)
        self.assertEqual("per-service-fallback",
                         scope["provenance"]["inventorySource"])
        self.assertTrue(any("Asset" in w or "asset" in w
                            for w in scope["warnings"]))
        self.assertEqual(4, len(scope["resources"]))
        by_type = {r["type"]: r for r in scope["resources"]}
        self.assertIn("run.googleapis.com/Service", by_type)
        self.assertIn("run.googleapis.com/Job", by_type)
        self.assertIn("cloudfunctions.googleapis.com/Function", by_type)

    def test_fallback_enumerates_pubsub_and_alloydb(self):
        """Both families are scoreable downstream, so omitting them was silent loss.

        A resource the inventory never sees cannot be assigned, cannot appear in
        the coverage equation, and produces no warning — it is simply absent.
        """

        runner = fake_runner([
            ("auth list", [{"account": "ops@acme.example", "status": "ACTIVE"}]),
            ("storage buckets list", []),
            ("sql instances list", []),
            ("compute instances list", []),
            ("bq ", []),
            ("run services list", []),
            ("run jobs list", []),
            ("functions list", []),
            ("pubsub topics list", [{"name": "projects/acme/topics/events", "labels": {"env": "prod"}}]),
            ("pubsub subscriptions list", [{"name": "projects/acme/subscriptions/events-sub"}]),
            ("alloydb clusters list",
             [{"name": "projects/acme/locations/us-east4/clusters/core", "labels": {}}]),
            ("alloydb instances list",
             [{"name": "projects/acme/locations/us-east4/clusters/core/instances/primary"}]),
        ])
        scope = self.mod.inventory_gcp("acme-prod", self.patterns,
                                       runner=runner, use_asset_api=False)

        by_type = {r["type"]: r for r in scope["resources"]}
        self.assertEqual("events", by_type["pubsub.googleapis.com/Topic"]["identifier"])
        self.assertEqual({"env": "prod"}, by_type["pubsub.googleapis.com/Topic"]["tags"])
        self.assertEqual("events-sub", by_type["pubsub.googleapis.com/Subscription"]["identifier"])
        self.assertEqual("core", by_type["alloydb.googleapis.com/Cluster"]["identifier"])
        self.assertEqual("us-east4", by_type["alloydb.googleapis.com/Cluster"]["region"])
        self.assertEqual("primary", by_type["alloydb.googleapis.com/Instance"]["identifier"])
        # Nothing here should have been reported as un-enumerated. Match the
        # specific failure wording: the degraded-inventory warning legitimately
        # names both families in the list of what the fallback covers.
        self.assertFalse([w for w in scope["warnings"] if "were not enumerated" in w and ("Pub/Sub" in w or "AlloyDB" in w)])
        self.assertFalse(any("Control-asset coverage unavailable" in w for w in scope["warnings"]))

    def service_runner(self, responses=None, failures=None):
        calls = []
        responses = responses or {}
        failures = failures or {}

        def run(args):
            calls.append(args)
            joined = " ".join(args)
            if args[:3] == ["gcloud", "asset", "list"]:
                raise AssertionError("Cloud Asset must not be called")
            for needle, error in failures.items():
                if needle in joined:
                    raise error
            if "auth list" in joined:
                return json.dumps([{"account": "ops@acme.example"}])
            for needle, payload in responses.items():
                if needle in joined:
                    return json.dumps(payload)
            return "[]"

        run.calls = calls
        return run

    def test_service_api_controls_nested_resources_and_binding_identity(self):
        ring = "projects/acme-prod/locations/us-east4/keyRings/main"
        account = "worker@acme-prod.iam.gserviceaccount.com"
        key = "projects/acme-prod/serviceAccounts/456/keys/key1"
        repository = "projects/acme-prod/locations/us-east4/repositories/releases"
        image = repository + "/dockerImages/app%2Fworker@sha256:abc"
        policy = {"version": 3, "bindings": [{"role": "roles/viewer", "members": ["user:a"],
                                             "condition": {"expression": "true"}}]}
        runner = self.service_runner({
            "projects describe": {"projectId": "acme-prod", "projectNumber": "123"},
            "projects get-iam-policy": policy,
            "secrets locations list": [{"locationId": "us-east4"}],
            "secrets list --location": [{"name": "projects/123/locations/us-east4/secrets/regional"}],
            "secrets list": [{"name": "projects/123/secrets/db", "replication": {"automatic": {}},
                              "payload": "DO-NOT-STORE"}],
            "kms locations list": [{"locationId": "us-east4"}, {"locationId": "global"}],
            "kms keyrings list --location us-east4": [{"name": ring}],
            "kms keyrings list --location global": [{"name": ring.replace("us-east4", "global")}],
            "kms keys list --location us-east4": [{"name": ring + "/cryptoKeys/db"}],
            "kms keys list --location global": [{"name": ring.replace("us-east4", "global") + "/cryptoKeys/db"}],
            "iam service-accounts list": [{"email": account, "uniqueId": "456"}],
            "iam service-accounts keys list": [{"name": key, "keyType": "USER_MANAGED", "privateKeyData": "DO-NOT-STORE"}],
            "iam roles list": [{"name": "projects/acme-prod/roles/deployer"}],
            "iam roles describe": {"name": "projects/acme-prod/roles/deployer", "includedPermissions": ["run.services.update"]},
            "compute networks subnets list": [{"name": "nodes", "region": "us-east4", "network": "projects/acme-prod/global/networks/prod"}],
            "compute networks list": [{"name": "prod"}],
            "compute firewall-rules list": [{"name": "allow-web", "network": "projects/acme-prod/global/networks/prod"}],
            "compute images list": [{"name": "base"}],
            "compute target-https-proxies list": [{"name": "web"}],
            "container fleet memberships list": [{"name": "projects/acme-prod/locations/global/memberships/prod"}],
            "artifacts repositories list": [{"name": repository, "format": "DOCKER"}],
            "artifacts docker images list": [{"package": "us-east4-docker.pkg.dev/acme-prod/releases/app/worker", "version": "sha256:abc", "metadata": {"name": image}}],
            "container clusters list": [{"name": "prod", "location": "us-east4"}],
            "container node-pools list": [{"name": "default", "config": {"metadata": {"token": "DO-NOT-STORE"}}}],
            "container binauthz policy export": {"defaultAdmissionRule": {"evaluationMode": "ALWAYS_ALLOW"}},
        })
        scope = self.mod.inventory_gcp("acme-prod", [], runner=runner, use_asset_api=False)
        resources = scope["resources"]
        by_type = {}
        for resource in resources:
            by_type.setdefault(resource["type"], []).append(resource)
        self.assertTrue(set(self.mod.CONTROL_TYPES) - {self.mod.BINDING_TYPE, "bigquery.googleapis.com/Dataset", "cloudfunctions.googleapis.com/Function"} <= set(by_type))
        self.assertEqual({ring + "/cryptoKeys/db", ring.replace("us-east4", "global") + "/cryptoKeys/db"},
                         {r["identifier"] for r in by_type["cloudkms.googleapis.com/CryptoKey"]})
        self.assertEqual(account, by_type["iam.googleapis.com/ServiceAccount"][0]["identifier"])
        self.assertEqual(key, by_type["iam.googleapis.com/ServiceAccountKey"][0]["identifier"])
        self.assertEqual(image, by_type["artifactregistry.googleapis.com/DockerImage"][0]["identifier"])
        self.assertEqual("prod", by_type["compute.googleapis.com/Subnetwork"][0]["network"])
        control = load_script("gcp_control_assets")
        expected = self.mod._map_asset(control.binding_assets({
            "name": "//cloudresourcemanager.googleapis.com/projects/123",
            "assetType": "cloudresourcemanager.googleapis.com/Project", "iamPolicy": policy})[0], [], "acme-prod")
        self.assertEqual(expected, by_type[self.mod.BINDING_TYPE][0])
        self.assertNotIn("DO-NOT-STORE", json.dumps(scope))
        self.assertFalse(scope["warnings"][1:])
        for call in runner.calls:
            if call[0] == "gcloud" and call[1:3] != ["auth", "list"]:
                self.assertEqual("acme-prod", call[call.index("--project") + 1])
        image_call = next(call for call in runner.calls if call[1:4] == ["compute", "images", "list"])
        self.assertIn("--no-standard-images", image_call)

    def test_failed_services_are_excluded_without_losing_other_resources(self):
        runner = self.service_runner(
            {"compute instances list": [{"name": "web", "zone": "us-east4-a"}]},
            {"storage buckets list": RuntimeError("SERVICE_DISABLED: Storage API is disabled"),
             "sql instances list": RuntimeError("PERMISSION_DENIED: sql.instances.list"),
             "bq ls": FileNotFoundError("bq is not installed")})
        scope = self.mod.inventory_gcp("acme-prod", [], runner=runner, use_asset_api=False)
        self.assertEqual(["web"], [r["identifier"] for r in scope["resources"]])
        results = scope["provenance"]["collectionResults"]
        statuses = {" ".join(r["command"]): r["status"] for r in results}
        self.assertEqual("service-disabled", next(s for c, s in statuses.items() if "storage buckets list" in c))
        self.assertEqual("unavailable", next(s for c, s in statuses.items() if "sql instances list" in c))
        self.assertTrue(any("PERMISSION_DENIED" in w for w in scope["warnings"]))
        self.assertEqual(results, self.mod.merge_scopes([scope])["scopes"][0]["provenance"]["collectionResults"])

    def test_unavailable_cloud_asset_switches_to_service_apis_once(self):
        service = self.service_runner({"secrets list": [{"name": "projects/123/secrets/db"}]})
        asset_calls = []

        def runner(args):
            if args[:3] == ["gcloud", "asset", "list"]:
                asset_calls.append(args)
                raise RuntimeError("SERVICE_DISABLED: cloudasset.googleapis.com")
            return service(args)

        scope = self.mod.inventory_gcp("acme-prod", [], runner=runner)
        self.assertEqual(1, len(asset_calls))
        self.assertEqual("per-service-fallback", scope["provenance"]["inventorySource"])
        self.assertEqual("db", scope["resources"][0]["identifier"])

    def test_cloud_asset_policy_failure_uses_attached_service_policy(self):
        uri = "//secretmanager.googleapis.com/projects/123/secrets/db"
        service = self.service_runner({"secrets get-iam-policy": {
            "bindings": [{"role": "roles/secretmanager.secretAccessor", "members": ["user:a"]}]}})

        def runner(args):
            if args[:3] == ["gcloud", "asset", "list"]:
                if "iam-policy" in args:
                    raise RuntimeError("PERMISSION_DENIED")
                return json.dumps([{"assetType": "secretmanager.googleapis.com/Secret", "name": uri}])
            return service(args)

        scope = self.mod.inventory_gcp("acme-prod", [], runner=runner)
        self.assertEqual("asset-api", scope["provenance"]["inventorySource"])
        self.assertEqual(2, len(scope["resources"]))
        self.assertEqual(uri, scope["resources"][1]["metadata"]["attached_resource"])
        self.assertFalse(any("secrets list" in " ".join(c) for c in service.calls))

    def test_workload_service_metadata_and_dataset_policy(self):
        dataset_uri = "//bigquery.googleapis.com/projects/acme-prod/datasets/events"
        runner = self.service_runner({
            "sql instances list": [{"name": "primary", "region": "us-east4", "settings": {"userLabels": {"env": "prod"}, "ipConfiguration": {"privateNetwork": "projects/acme-prod/global/networks/prod"}}}],
            "bq ls": [{"id": "acme-prod:events", "datasetReference": {"datasetId": "events"}}],
            "bq show": {"location": "US", "labels": {"env": "prod"}},
            "bq get-iam-policy": {"bindings": [{"role": "roles/bigquery.dataViewer", "members": ["user:a"]}]},
            "run services list": [{"metadata": {"name": "api", "labels": {"cloud.googleapis.com/location": "us-east4"}, "annotations": {"run.googleapis.com/binary-authorization": "default"}},
                                   "spec": {"env": {"PASSWORD": "DO-NOT-STORE"}}}],
            "functions list": [{"name": "projects/acme-prod/locations/us-east4/functions/fn", "environmentVariables": {"PASSWORD": "DO-NOT-STORE"}}],
            "alloydb clusters list": [{"name": "projects/acme-prod/locations/us-east4/clusters/db"}],
            "alloydb instances list": [{"name": "projects/acme-prod/locations/us-east4/clusters/db/instances/primary"}],
        })
        scope = self.mod.inventory_gcp("acme-prod", [], runner=runner, use_asset_api=False)
        by_type = {r["type"]: r for r in scope["resources"]}
        self.assertEqual("//cloudsql.googleapis.com/projects/acme-prod/instances/primary", by_type["sqladmin.googleapis.com/Instance"]["providerUri"])
        self.assertEqual("prod", by_type["sqladmin.googleapis.com/Instance"]["network"])
        self.assertEqual("events", by_type["bigquery.googleapis.com/Dataset"]["identifier"])
        self.assertEqual(dataset_uri, by_type[self.mod.BINDING_TYPE]["metadata"]["attached_resource"])
        self.assertEqual("default", by_type["run.googleapis.com/Service"]["metadata"]["binaryAuthorizationAnnotation"])
        self.assertEqual("primary", by_type["alloydb.googleapis.com/Instance"]["identifier"])
        self.assertNotIn("DO-NOT-STORE", json.dumps(scope))
        instance_call = next(c for c in runner.calls if c[1:4] == ["alloydb", "instances", "list"])
        self.assertEqual("db", instance_call[instance_call.index("--cluster") + 1])
        dataset_call = next(c for c in runner.calls if c[:2] == ["bq", "ls"])
        self.assertIn("--max_results", dataset_call)

    def test_asset_api_requests_every_scoreable_family(self):
        """The Asset API path and the fallback must agree on what is in scope.

        They are two routes to the same baseline; a family present in one and
        absent from the other makes coverage depend on whether the Asset API
        happened to be enabled.
        """

        for asset_type in ("pubsub.googleapis.com/Topic",
                           "pubsub.googleapis.com/Subscription",
                           "alloydb.googleapis.com/Cluster",
                           "alloydb.googleapis.com/Instance"):
            self.assertIn(asset_type, self.mod.GCP_ASSET_TYPES)

    def test_run_command_disables_prompts_and_closes_stdin(self):
        """gcloud offers to ENABLE a disabled API interactively.

        Unattended that prompt hangs the run, and this skill must never take a
        mutating action, so prompts are off and stdin is closed.
        """

        import subprocess as sp
        captured = {}

        def fake_run(args, **kwargs):
            captured.update(kwargs)
            return sp.CompletedProcess(args, 0, stdout="[]", stderr="")

        original = self.mod.subprocess.run
        self.mod.subprocess.run = fake_run
        try:
            self.mod.run_command(["gcloud", "alloydb", "clusters", "list"])
        finally:
            self.mod.subprocess.run = original

        self.assertEqual(sp.DEVNULL, captured.get("stdin"))
        self.assertEqual("1", (captured.get("env") or {}).get("CLOUDSDK_CORE_DISABLE_PROMPTS"))

    def test_merge_scopes_summary(self):
        scope = {"provider": "gcp", "project": "p", "provenance": {},
                 "resources": [{"type": "t", "identifier": "a", "tags": {},
                                "vdrTags": {}, "builtinPatterns": [],
                                "region": None, "network": None, "subnet": None}],
                 "tagSummary": {}, "warnings": []}
        doc = self.mod.merge_scopes([scope])
        self.assertEqual(1, doc["summary"]["scopeCount"])
        self.assertEqual(1, doc["summary"]["resourceCount"])
        self.assertEqual({"t": 1}, doc["summary"]["byType"])


class AwsInventoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_script("inventory_cloud_resources")
        cls.patterns = cls.mod.load_patterns(
            SKILL / "references" / "managed-resource-patterns.json")

    def make_runner(self):
        return fake_runner([
            ("sts get-caller-identity",
             {"Account": "123456789012",
              "Arn": "arn:aws:iam::123456789012:user/ops"}),
            ("s3api list-buckets",
             {"Buckets": [{"Name": "cf-templates-9x-us-east-1"},
                           {"Name": "acme-prod-data"}]}),
            ("s3api get-bucket-tagging",
             {"TagSet": [{"Key": "vdr.fedramp.io/multi-agency",
                           "Value": "true"}]}),
            ("s3api get-bucket-location", {"LocationConstraint": None}),
            ("ec2 describe-instances",
             {"Reservations": [{"Instances": [
                 {"InstanceId": "i-0abc", "VpcId": "vpc-11",
                  "SubnetId": "subnet-22",
                  "Placement": {"AvailabilityZone": "us-east-1a"},
                  "Tags": [{"Key": "Name", "Value": "web-1"},
                            {"Key": "aws:cloudformation:stack-name",
                              "Value": "web"}]}]}]}),
            ("rds describe-db-instances",
             {"DBInstances": [{"DBInstanceIdentifier": "prod-db",
                                "DBSubnetGroup": {"VpcId": "vpc-11"},
                                "AvailabilityZone": "us-east-1a",
                                "TagList": [{"Key": "env", "Value": "prod"}]}]}),
            ("ecs list-task-definitions",
             {"taskDefinitionArns": ["arn:aws:ecs:us-east-1:123456789012:task-definition/api-server:4"]}),
            ("ecs describe-task-definition",
             {"tags": [{"key": "env", "value": "prod"}]}),
            ("ecs list-clusters",
             {"clusterArns": ["arn:aws:ecs:us-east-1:123456789012:cluster/prod-cluster"]}),
            ("ecs describe-clusters", {"clusters": [{"tags": [{"key": "env", "value": "prod"}]}]}),
            ("ecs list-services",
             {"serviceArns": ["arn:aws:ecs:us-east-1:123456789012:service/prod-cluster/api-svc"]}),
            ("ecs describe-services",
             {"services": [{"serviceName": "api-svc", "tags": [{"Key": "env", "Value": "prod"}]}]}),
            ("lambda list-functions", {"Functions": []}),
        ])

    def test_lambda_inventory_keeps_same_name_functions_separate_by_arn(self):
        resources = []
        for region in ("us-east-1", "us-west-2"):
            arn = f"arn:aws:lambda:{region}:123456789012:function:deploy"
            zip_arn = f"arn:aws:lambda:{region}:123456789012:function:zip"
            runner = fake_runner([
                ("lambda list-functions", {"Functions": [
                    {"FunctionArn": arn, "PackageType": "Image", "Environment": {"Variables": {"SECRET": "test"}},
                     "VpcConfig": {"VpcId": "vpc-123", "SubnetIds": ["subnet-1", "subnet-2"]}},
                    {"FunctionArn": zip_arn, "PackageType": "Zip"},
                    {"FunctionArn": f"arn:aws:lambda:{region}:123456789012:function:"},
                ]}),
                ("lambda list-tags", {"Tags": {"vdr.fedramp.io/multi-agency": "true"}}),
                (f"--function-name {arn}", {"FunctionUrlConfigs": [
                    {"FunctionUrl": "https://example.test/", "FunctionArn": arn, "AuthType": "AWS_IAM"},
                ]}),
                (f"--function-name {zip_arn}", {"FunctionUrlConfigs": []}),
            ])
            warnings = []
            patterns = [item for item in self.patterns if item.get("provider") == "aws"]
            image, zipped = self.mod._aws_lambda_inventory(
                runner, "prod", region, patterns, warnings, "123456789012",
            )
            self.assertEqual([f"A Lambda function in {region} has no in-scope function ARN"], warnings)
            self.assertEqual(arn, image["providerUri"])
            self.assertEqual("Image", image["packageType"])
            self.assertEqual("Zip", zipped["packageType"])
            self.assertEqual([], zipped["functionUrls"])
            self.assertEqual(["subnet-1", "subnet-2"], image["subnets"])
            self.assertEqual({"vdr.fedramp.io/multi-agency": "true"}, image["vdrTags"])
            self.assertEqual([{"targetArn": arn, "authentication": "AWS_IAM"}], image["functionUrls"])
            self.assertNotIn("SECRET", json.dumps(image))
            resources.append(image)
        self.assertEqual(["deploy", "deploy"], [entry["name"] for entry in resources])
        self.assertEqual(2, len({entry["identifier"] for entry in resources}))

    def test_lambda_arn_validation_and_package_type_default(self):
        region = "us-east-1"
        valid_arn = f"arn:aws:lambda:{region}:123456789012:function:orders"
        gov_arn = "arn:aws-us-gov:lambda:us-gov-west-1:123456789012:function:gov-orders"
        bad_arns = [
            f"arn:aws:lambda:{region}:123456789012:function:",
            f"arn:aws:lambda:{region}:123456789012:function:   ",
            f"arn::lambda:{region}:123456789012:function:orders",
            f"arn:   :lambda:{region}:123456789012:function:orders",
            f"arn:aws:lambda:{region}::function:orders",
            f"arn:aws:lambda:{region}:   :function:orders",
            12345,
            None,
        ]
        runner = fake_runner([
            ("lambda list-functions", {"Functions": [
                {"FunctionArn": bad} for bad in bad_arns
            ] + [
                {"FunctionArn": valid_arn, "PackageType": None},
            ]}),
            ("lambda list-tags", {"Tags": {}}),
            ("lambda list-function-url-configs", {"FunctionUrlConfigs": []}),
        ])
        warnings = []
        patterns = [item for item in self.patterns if item.get("provider") == "aws"]
        resources = self.mod._aws_lambda_inventory(
            runner, "prod", region, patterns, warnings, None,
        )
        self.assertEqual([valid_arn], [r["identifier"] for r in resources])
        self.assertEqual("Zip", resources[0]["packageType"])
        self.assertEqual(len(bad_arns), len(warnings))
        self.assertTrue(all("has no in-scope function ARN" in w for w in warnings))

        gov_runner = fake_runner([
            ("lambda list-functions", {"Functions": [{"FunctionArn": gov_arn}]}),
            ("lambda list-tags", {"Tags": {}}),
            ("lambda list-function-url-configs", {"FunctionUrlConfigs": []}),
        ])
        gov_warnings = []
        gov_resources = self.mod._aws_lambda_inventory(
            gov_runner, "prod", "us-gov-west-1", patterns, gov_warnings, "123456789012",
        )
        self.assertEqual([gov_arn], [r["identifier"] for r in gov_resources])
        self.assertEqual("Zip", gov_resources[0]["packageType"])
        self.assertEqual([], gov_warnings)

    def test_lambda_pagination_markers_and_guards(self):
        region = "us-east-1"
        arn1 = f"arn:aws:lambda:{region}:123456789012:function:fn-1"
        arn2 = f"arn:aws:lambda:{region}:123456789012:function:fn-2"
        arn3 = f"arn:aws:lambda:{region}:123456789012:function:fn-3"
        runner = fake_runner([
            ("lambda list-functions --marker fn-page-3", {"Functions": [{"FunctionArn": arn3}]}),
            ("lambda list-functions --marker fn-page-2", {"Functions": [{"FunctionArn": arn2}], "NextMarker": "fn-page-3"}),
            ("lambda list-functions", {"Functions": [{"FunctionArn": arn1}], "NextMarker": "fn-page-2"}),
            ("lambda list-tags", {"Tags": {}}),
            (f"list-function-url-configs --function-name {arn1} --marker url-page-2", {
                "FunctionUrlConfigs": [
                    {"FunctionUrl": "https://u2.example.test/", "FunctionArn": f"{arn1}:prod", "AuthType": "NONE"},
                ],
            }),
            (f"list-function-url-configs --function-name {arn1}", {
                "FunctionUrlConfigs": [
                    {"FunctionUrl": "https://u1.example.test/", "FunctionArn": arn1, "AuthType": "AWS_IAM"},
                ],
                "NextMarker": "url-page-2",
            }),
            ("lambda list-function-url-configs", {"FunctionUrlConfigs": []}),
        ])
        warnings = []
        patterns = [item for item in self.patterns if item.get("provider") == "aws"]
        resources = self.mod._aws_lambda_inventory(
            runner, "prod", region, patterns, warnings, "123456789012",
        )
        self.assertEqual([arn1, arn2, arn3], [r["identifier"] for r in resources])
        self.assertEqual(
            [
                {"targetArn": arn1, "authentication": "AWS_IAM"},
                {"targetArn": f"{arn1}:prod", "authentication": "NONE"},
            ],
            resources[0]["functionUrls"],
        )
        self.assertEqual([], warnings)

        single_runner = fake_runner([
            ("lambda list-functions", {"Functions": [{"FunctionArn": arn1}]}),
            ("lambda list-tags", {"Tags": {}}),
            ("lambda list-function-url-configs", {"FunctionUrlConfigs": []}),
        ])
        single_warnings = []
        self.mod._aws_lambda_inventory(
            single_runner, "prod", region, patterns, single_warnings, "123456789012",
        )
        self.assertEqual([], single_warnings)
        self.assertEqual(1, sum(1 for c in single_runner.calls if "list-functions" in c))
        self.assertEqual(1, sum(1 for c in single_runner.calls if "list-function-url-configs" in c))
        self.assertFalse(any("--marker" in c for c in single_runner.calls))

        cycle_runner = fake_runner([
            ("lambda list-functions --marker loop-1", {"Functions": [{"FunctionArn": arn2}], "NextMarker": "loop-1"}),
            ("lambda list-functions", {"Functions": [{"FunctionArn": arn1}], "NextMarker": "loop-1"}),
            ("lambda list-tags", {"Tags": {}}),
            ("lambda list-function-url-configs", {"FunctionUrlConfigs": []}),
        ])
        cycle_warnings = []
        cycle_resources = self.mod._aws_lambda_inventory(
            cycle_runner, "prod", region, patterns, cycle_warnings, "123456789012",
        )
        self.assertEqual([arn1, arn2], [r["identifier"] for r in cycle_resources])
        self.assertEqual(1, len(cycle_warnings))
        self.assertIn("NextMarker", cycle_warnings[0])

        token_runner = fake_runner([
            ("lambda list-functions", {"Functions": [{"FunctionArn": arn1}], "NextToken": "tok-2"}),
            ("lambda list-tags", {"Tags": {}}),
            ("lambda list-function-url-configs", {
                "FunctionUrlConfigs": [
                    {"FunctionUrl": "https://u1.example.test/", "FunctionArn": arn1, "AuthType": "AWS_IAM"},
                ],
                "NextToken": "url-tok-2",
            }),
        ])
        token_warnings = []
        token_resources = self.mod._aws_lambda_inventory(
            token_runner, "prod", region, patterns, token_warnings, "123456789012",
        )
        self.assertEqual([arn1], [r["identifier"] for r in token_resources])
        self.assertEqual(2, len(token_warnings))
        self.assertTrue(all("NextToken" in w for w in token_warnings))

    def test_lambda_empty_stdout_and_malformed_json_degrade_with_warnings(self):
        region = "us-east-1"
        arn = f"arn:aws:lambda:{region}:123456789012:function:orders"
        patterns = [item for item in self.patterns if item.get("provider") == "aws"]

        warnings = []
        resources = self.mod._aws_lambda_inventory(
            fake_runner([("lambda list-functions", "")]),
            "prod", region, patterns, warnings, "123456789012",
        )
        self.assertEqual([], resources)
        self.assertEqual([f"Lambda functions were not enumerated for region {region}"], warnings)

        warnings = []
        resources = self.mod._aws_lambda_inventory(
            fake_runner([("lambda list-functions", "{not-json")]),
            "prod", region, patterns, warnings, "123456789012",
        )
        self.assertEqual([], resources)
        self.assertEqual([f"Lambda functions were not enumerated for region {region}"], warnings)

        warnings = []
        resources = self.mod._aws_lambda_inventory(
            fake_runner([
                ("lambda list-functions", {"Functions": [{"FunctionArn": arn}]}),
                ("lambda list-tags", ""),
                ("lambda list-function-url-configs", "{bad-json"),
            ]),
            "prod", region, patterns, warnings, "123456789012",
        )
        self.assertEqual([arn], [r["identifier"] for r in resources])
        self.assertEqual({}, resources[0]["tags"])
        self.assertNotIn("functionUrls", resources[0])
        self.assertEqual(
            [
                f"Lambda tags were not read for {arn}",
                f"Lambda Function URLs were not read for {arn}",
            ],
            warnings,
        )

    def test_aws_inventory(self):
        runner = self.make_runner()
        scope = self.mod.inventory_aws("prod", ["us-east-1"],
                                       self.patterns, runner=runner)
        self.assertEqual("aws", scope["provider"])
        self.assertEqual("123456789012", scope["account"])
        self.assertEqual("prod", scope["provenance"]["profile"])
        self.assertEqual([], scope["warnings"])
        by_id = {r["identifier"]: r for r in scope["resources"]}
        self.assertEqual(["aws-cloudformation-templates"],
                         by_id["cf-templates-9x-us-east-1"]["builtinPatterns"])
        self.assertEqual({"vdr.fedramp.io/multi-agency": "true"},
                         by_id["acme-prod-data"]["vdrTags"])
        ec2 = by_id["i-0abc"]
        self.assertEqual("web-1", ec2["name"])
        self.assertEqual("vpc-11", ec2["network"])
        self.assertEqual("subnet-22", ec2["subnet"])
        self.assertIn("aws-cloudformation-managed", ec2["builtinPatterns"])
        self.assertEqual("AWS::RDS::DBInstance", by_id["prod-db"]["type"])
        self.assertEqual("AWS::ECS::TaskDefinition", by_id["api-server:4"]["type"])
        self.assertEqual({"env": "prod"}, by_id["api-server:4"]["tags"])
        self.assertEqual("AWS::ECS::Service", by_id["prod-cluster/api-svc"]["type"])
        self.assertEqual("AWS::ECS::Cluster", by_id["prod-cluster"]["type"])
        self.assertEqual({"env": "prod"}, by_id["prod-cluster"]["tags"])
        self.assertIn(":task-definition/api-server:4", by_id["api-server:4"]["providerUri"])
        # every aws call pins the confirmed profile
        for call in runner.calls:
            if call and call[0] == "aws":
                self.assertIn("--profile", call)
                self.assertIn("prod", call)

    def test_aws_ec2_name_uses_trimmed_name_tag_with_instance_id_fallback(self):
        runner = fake_runner([
            ("ec2 describe-instances",
             {"Reservations": [{"Instances": [
                 {"InstanceId": "i-0tagged", "VpcId": "vpc-11", "SubnetId": "subnet-22",
                  "Tags": [{"Key": "Name", "Value": "  gss-tsw-01  "}]},
                 {"InstanceId": "i-0untagged", "VpcId": "vpc-11", "SubnetId": "subnet-22",
                  "Tags": [{"Key": "env", "Value": "prod"}]},
                 {"InstanceId": "i-0blank", "VpcId": "vpc-11", "SubnetId": "subnet-22",
                  "Tags": [{"Key": "Name", "Value": "   "}]},
             ]}]}),
            ("rds describe-db-instances", {"DBInstances": []}),
            ("ecs list-task-definitions", {"taskDefinitionArns": []}),
            ("ecs list-clusters", {"clusterArns": []}),
            ("lambda list-functions", {"Functions": []}),
        ])
        aws_patterns = [p for p in self.patterns if p.get("provider") == "aws"]
        resources = self.mod._aws_region_inventory(
            runner, "prod", "us-east-1", aws_patterns, [], "123456789012"
        )
        by_id = {r["identifier"]: r for r in resources}
        self.assertEqual("gss-tsw-01", by_id["i-0tagged"]["name"])
        self.assertEqual("i-0untagged", by_id["i-0untagged"]["name"])
        self.assertEqual("i-0blank", by_id["i-0blank"]["name"])
