# `vdr-cloud.yaml` schema and resolution reference

`vdr-cloud.yaml` (`kind: CloudResourceScoringConfig`) is the central,
reviewable assignment surface for non-Kubernetes cloud resources: object
storage, VMs, managed SQL, and the other CIS Foundations-addressed families,
matched by name, tags, network, resource type, or whole account/project. It is
the cloud analogue of the `vdr-fedramp` scoring ConfigMap. Per-resource
`vdr.fedramp.io/*` tags (the `tag-terraform-vdr-assets` path) remain valid but
are demoted to the exception/override mechanism.

**TSW consumes this policy automatically in managed deployments.** The plugin can optionally consume the same file with `--cloud-config FILE` for standalone ECS, Lambda, and Cloud Run scans. Managed TCS jobs leave the flag unset.
Rules become effective only when the deployed consumer collects their resource
types and accepts the document. Do not claim coverage from YAML alone.

## Contents

1. [Document schema](#document-schema)
2. [Resolution precedence](#resolution-precedence)
3. [Independent per-attribute resolution](#independent-per-attribute-resolution)
4. [Rule-family fields](#rule-family-fields)
5. [Primary identifiers](#primary-identifiers)
6. [Value and comment conventions](#value-and-comment-conventions)
7. [Operator-attested internet reachability](#operator-attested-internet-reachability)
8. [Fail-loud stance on broad defaults](#fail-loud-stance-on-broad-defaults)
9. [Assignment-plan JSON shape](#assignment-plan-json-shape)

## Document schema

A standalone YAML file (not a Kubernetes object), emitted to
`./vdr-cloud-output/vdr-cloud.yaml`:

```yaml
apiVersion: vdr.fedramp.io/v1alpha1
kind: CloudResourceScoringConfig

# Global fallbacks. Fail-closed provisional values when unattested: class "D",
# multiAgency "true", each annotated with confidence and manual-review
# comments, same as the Kubernetes skill.
defaults:
  class: "C"
  multiAgency: "false"

# Optional named-archetype catalog, same semantics as scoring.yaml. Only for a
# CSP that intentionally runs a named-archetype system; never to compile a
# decision trace.
archetypes: {}

scopes:
  - provider: gcp
    project: acme-prod            # AWS scopes use `account: "123456789012"`
    # confidence: high | operator-confirmed FedRAMP Moderate authorization
    class: "C"
    # confidence: high | operator-confirmed single-agency deployment
    multiAgency: "false"

    nameRules:                    # glob or regex against the primary identifier
      # confidence: high | operator attested customer PHI store
      - {type: storage.googleapis.com/Bucket, match: "acme-prod-customer-data",
         securityImpactProfile: regulated-data.record-keeping.mission-essential}
      # confidence: high | operator attested cross-agency exchange bucket;
      # SIP still resolves from broader rules
      - {type: storage.googleapis.com/Bucket, match: "acme-prod-agency-exchange",
         multiAgency: "true"}
      # confidence: high | operator-attested: SSH reachable only through the
      #   agency transfer allowlist (12 CIDRs on the LB backend firewall)
      # manual-review: re-attest whenever the allowlist widens; a WAF or DDoS
      #   service in front of this LB would NOT justify this attestation
      - {type: compute.googleapis.com/Instance, match: "sftp-*",
         internetReachable: "false",
         internetReachableJustification: "Port 22 reachable only from the 12
           operator-maintained agency source CIDRs enforced on the LB backend
           firewall; no unrestricted ingress path exists."}
      # builtin-pattern: gcp-cloudfunctions-staging
      # confidence: medium | provider-created transient artifact store; contents
      #   are deploy-time only and overwritten on update
      # manual-review: CR:M is a failsafe for sensitive material embedded in
      #   code/templates; an operator may attest down with a direct vector after
      #   verifying contents. Confirm nothing re-consumes artifacts post-deploy.
      - {type: storage.googleapis.com/Bucket, match: "gcf-sources-*",
         securityImpactProfile: service-content.disposable-state.deferrable-work}

    tagRules:                     # every key/value must match; values may be globs
      # confidence: high | operator-governed data classification taxonomy
      - {matchTags: {data-class: "phi"},
         securityImpactProfile: regulated-data.record-keeping.mission-essential}

    networkRules:                 # network-attached resources only (VMs, SQL, ...)
      # confidence: medium | prod VPC hosts only the core service path
      # manual-review: verify no ancillary workloads share prod-vpc
      - {network: prod-vpc, type: "sqladmin.googleapis.com/Instance",
         securityImpactProfile: regulated-data.authoritative-record.mission-essential}

    typeRules:                    # whole resource family in this scope
      # confidence: medium | fleet role inferred from instance templates
      # manual-review: confirm no VM holds regulated payload data locally
      - {type: "compute.googleapis.com/Instance",
         securityImpactProfile: service-content.record-keeping.operations-support}
```

One multi-scope document only: each GCP project / AWS account / Azure subscription is one `scopes:`
entry. Azure uses `provider: azure` with `subscription: "<uuid>"`. There is no per-scope split file. A scope whose inventory failed is
excluded and reported, never emitted as a silently partial block.

## Resolution precedence

Precedence per resource, most specific first:

1. the resource's own `vdr.fedramp.io/*` tag or label (override; canonical or
   provider-encoded form);
2. `nameRules`;
3. `tagRules`;
4. `networkRules`;
5. `typeRules`;
6. for ServiceAccountKey SIP only, the unambiguous owning service account's
   complete SIP (same authorized project/source/tenant); missing, ambiguous or
   unresolved owners fail closed, and explicit key rules above still win.
   For CryptoKey SIP and multiAgency, inherit the unambiguous owning KeyRing's
   resolved values within the same authorized project/source/tenant; match the
   full location/ring path, not a short name. Missing, ambiguous or unresolved
   rings fail closed for inherited values; explicit key values above win;
7. scope `class` / `multiAgency` / optional scope `securityImpactProfile`
   (scope level may set `internetReachable: "true"`, never `"false"` — see
   [Operator-attested internet reachability](#operator-attested-internet-reachability));
8. global `defaults`;
9. fail-loud validation error.

Within a family, the first match in document order wins. Families never mix: a
matching `nameRule` always beats every `tagRule`, and so on down the chain. A
resource that no rule matches and that no scope or global default covers is a
**validation error**, not a silent inheritance. The explicitly defined key-to-SA
SIP fallback and CryptoKey-to-KeyRing SIP/multiAgency fallback are the only
parent inheritance in this precedence chain. Class and reachability resolve
independently on both key types; SA keys also resolve multiAgency independently.

## Independent per-attribute resolution

Each attribute resolves independently down the same chain. `securityImpactProfile`
resolves from the first rule (in family then document order) that sets
`securityImpactProfile`; `multiAgency` resolves from the first rule that sets
`multiAgency`; `internetReachable` resolves from the first rule that sets
`internetReachable`. A one-line `nameRule` can flip `multiAgency` for a single
resource while its SIP continues to resolve from a broader rule. Any rule in
any family may carry any combination of the three; a rule must carry at least
one.

`internetReachable` differs from the other two in what it overrides. SIP,
Class, and `multiAgency` have no automated producer — this document is their
only source. `internetReachable` **displaces an evidence-backed verdict** that
TSW's inventory evaluator computed from firewall, route, and load-balancer
facts. It is therefore the one attribute that carries a mandatory justification
and is refused at the `defaults` level.

## Rule-family fields

`type` compares **exactly** (provider asset-inventory type strings, exactly
what `gcloud asset list` and the AWS Config/tagging APIs emit, so discovery
needs no mapping layer). The match fields `match`, `matchTags` values,
`network`, `subnet`, `region` are `fnmatch` globs.
`matchRegex` is an explicit regular-expression alternative to `match` in
`nameRules` only; existing glob fields never change meaning.

The exception is `vdr.fedramp.io/IAMBinding`, an explicitly synthetic allow-grant
type derived from IAM-policy metadata, not a provider-native resource.

Both GCP discovery paths record a Compute Engine instance's zone in `region`
(e.g. `us-central1-a`). Older service-inventory snapshots used the true region
(`us-central1`); use region globs tolerant of both (e.g. `us-central1*`) when
matching historical inventories.

| Family | Required field | Optional narrowing fields | Notes |
|---|---|---|---|
| `nameRules` | exactly one of `match` or `matchRegex` | `type`, `matchTags`, `region` | always pin `type`; mandatory for regex |
| `tagRules` | `matchTags` | `type`, `region` | every key/value in `matchTags` must match; values may be globs |
| `networkRules` | `network` | `subnet`, `type`, `region` | applies only to network-attached types; can never match a global resource such as a bucket |
| `typeRules` | `type` | `region` | matches a whole resource family in the scope |

Any rule may also set `securityImpactProfile`, `multiAgency`, or
`internetReachable`, in any combination; at least one is required. A rule
setting `internetReachable: "false"` must also set
`internetReachableJustification`. Optional secondary constraints AND together within a rule, so
compound matches need no extra mechanism. A `networkRule` whose `type` is a
global (non-network-attached) type fails validation.

### Regex name rules

`matchRegex` is a non-empty string matching the **entire primary identifier**,
case-sensitive by default. Anchors are optional; this is not substring search.
It uses Python's `regex` package (`regex>=2024.11.4`, VERSION0 default) identically
in the skill renderer/validator/delta helper and TSW. Inline flags such as
`(?i)` may deliberately change case sensitivity. Patterns are limited to 2,048
characters and each match has a 25 ms timeout. Invalid syntax, simultaneous
non-null `match`/`matchRegex`, a missing type, and use outside `nameRules` fail
validation. A runtime timeout fails the evaluation rather than falling through
to a broader rule. TSW acceptance rolls back and keeps the last accepted policy.

For a finite coherent group, prefer explicit alternatives to an overly broad
`.*`:

```yaml
nameRules:
  # confidence: medium | reviewed deployment identities with the same role
  # manual-review: Confirm grants and whether outage blocks recovery.
  - type: iam.googleapis.com/ServiceAccount
    matchRegex: '(deploy|image-builder|bootstrap)@acme-prod\.iam\.gserviceaccount\.com'
    securityImpactProfile: privileged-access.release-control.change-deferred
```

Single-quoted YAML preserves regex backslashes; double-quoted YAML requires
`\\` for a literal backslash. The renderer always emits safely quoted regex
strings. Match regexes against the identifier table below, not arbitrary
display names or provider URIs (note that `AWS::EC2::Instance` uses the EC2
`Name` tag when present, per the table below). Optional type/tag/region constraints AND
with the regex. Regex and glob rules share document order and per-attribute
precedence; regex is not a higher-priority rule family.

One grouped rule has one evidence/confidence/review note. Expand every current
match into the coverage ledger and verify equal CR/IR/AR consequences. Do not
group privileged runtime identities with deployment-only identities just
because their names resemble each other. The coverage-only update skill keeps
existing rules unchanged; consolidating existing rules is a separately requested
refactor, checked for equivalent resolved attributes against the same inventory.

## Primary identifiers

`match` globs or `matchRegex` expressions match the type's **primary identifier**
(TSW's `InventoryResource.name`), fixed by this table. For `AWS::EC2::Instance`,
TSW sets `InventoryResource.name` to the EC2 `Name` tag when present (non-blank)
and falls back to the `i-...` instance ID only when untagged, while coverage
retains the immutable instance ID as `identifier`. For tagged or ephemeral
EC2/EKS/ASG instances, prefer `tagRules` (such as `Name`, `eks:nodegroup-name`,
or `aws:autoscaling:groupName`), `networkRules`, or `typeRules` over `nameRules`
by instance ID.

| Provider | Resource type | Primary identifier |
|---|---|---|
| GCP | `storage.googleapis.com/Bucket` | bucket name |
| GCP | `sqladmin.googleapis.com/Instance` | Cloud SQL instance name |
| GCP | `compute.googleapis.com/Instance` | GCE instance name |
| GCP | `bigquery.googleapis.com/Dataset` | BigQuery dataset id |
| GCP | `run.googleapis.com/Service` | Cloud Run service name |
| GCP | `run.googleapis.com/Job` | Cloud Run job name |
| GCP | `cloudfunctions.googleapis.com/Function` | Cloud Function name |
| GCP | `pubsub.googleapis.com/Topic` | Pub/Sub topic name (last segment, not the full path) |
| GCP | `pubsub.googleapis.com/Subscription` | Pub/Sub subscription name (last segment) |
| GCP | `alloydb.googleapis.com/Cluster` | AlloyDB cluster id |
| GCP | `alloydb.googleapis.com/Instance` | AlloyDB instance id |
| GCP | `secretmanager.googleapis.com/Secret` | secret ID |
| GCP | `cloudkms.googleapis.com/CryptoKey` | full `projects/.../locations/.../keyRings/.../cryptoKeys/...` path |
| GCP | `cloudkms.googleapis.com/KeyRing` | full `projects/.../locations/.../keyRings/...` path |
| GCP | `iam.googleapis.com/ServiceAccount` | service account email |
| GCP | `iam.googleapis.com/ServiceAccountKey` | full `projects/.../serviceAccounts/.../keys/...` path, metadata only |
| GCP | `iam.googleapis.com/Role` | full project custom-role path; built-in roles are grant evidence |
| GCP | `cloudresourcemanager.googleapis.com/Project` | project ID, not project number |
| GCP | `compute.googleapis.com/Firewall` | firewall rule name |
| GCP | `compute.googleapis.com/Network` | network name |
| GCP | `compute.googleapis.com/Subnetwork` | subnet name |
| GCP | `compute.googleapis.com/TargetHttpProxy`, `TargetHttpsProxy`, `TargetSslProxy`, `TargetTcpProxy`, `TargetGrpcProxy` | proxy name; each rule uses its full asset type |
| GCP | `container.googleapis.com/Cluster` | cluster name |
| GCP | `container.googleapis.com/NodePool` | full `projects/.../locations/.../clusters/.../nodePools/...` path |
| GCP | `gkehub.googleapis.com/Membership` | fleet membership name |
| GCP | `binaryauthorization.googleapis.com/Policy` | full `projects/.../policy` path |
| GCP | `compute.googleapis.com/Image` | VM image name |
| GCP | `artifactregistry.googleapis.com/Repository` | full `projects/.../locations/.../repositories/...` path |
| GCP | `artifactregistry.googleapis.com/DockerImage` | full `projects/.../locations/.../repositories/.../dockerImages/...` path |
| GCP | `vdr.fedramp.io/IAMBinding` | `binding-<SHA256>`; synthetic attached-resource/member/role/condition identity |
| AWS | `AWS::S3::Bucket` | S3 bucket name |
| AWS | `AWS::EC2::Instance` | EC2 `Name` tag when set (non-blank), falling back to instance ID (`i-...`) when untagged; coverage uses the instance ID. Prefer `tagRules` / `networkRules` for tagged or ephemeral instances |
| AWS | `AWS::RDS::DBInstance` | RDS DB identifier |
| AWS | `AWS::Lambda::Function` | unqualified function name for rule matching, with `region` to distinguish same-name functions; coverage uses the full unqualified ARN |
| AWS | `AWS::ECS::TaskDefinition` | ECS Task Definition `family:revision` (e.g. `api-server:4`) |
| AWS | `AWS::ECS::Service` | ECS Service identifier (`cluster/service` or `service`) |
| AWS | `AWS::ECS::Cluster` | ECS Cluster name |

### Azure identifiers and discovery

Azure Commercial and Government subscriptions are discovered through read-only
`az` CLI commands. See [Azure inventory](azure-inventory.md) for supported ARM
types, explicit subscription selection, safe projections, and partial coverage.

Azure inventory `identifier` / `providerUri` retain the complete normalized ARM
ID for coverage. `nameRules` match the separate short `name`, including a final
child name, to match TSW. Pin `type` and inspect same-name matches across resource
groups; use appropriate tag/region constraints for narrower assignments.
Network/subnet rules support known full ARM IDs or short names case-insensitively.
Storage accounts are not network-attached rule targets.

## Value and comment conventions

- SIP values use **canonical dotted form** inside this document: a direct
  vector (`cr-h_ir-m_ar-l`), a governed decision trace
  (`<disclosure>.<trusted-change>.<dependency>`), or a named archetype. Provider
  label encodings apply to actual cloud tags. GCP `vdr_fedramp_io_*` keys and
  `__` trace separators are decoded at discovery. Azure dotted tags remain
  metadata / explicit `matchTags` evidence unless the deployed consumer accepts
  them as overrides; see [Azure inventory](azure-inventory.md). Provider
  encodings never appear in the YAML `securityImpactProfile` value. See
  `../../tag-terraform-vdr-assets/references/cis-asset-map.md` for the encoding
  rules.
- `class`, `multiAgency`, and `internetReachable` are quoted strings
  (`"A"`–`"D"`, `"true"`/`"false"`), same as `vdr-fedramp`.
- `internetReachableJustification` is free text, required and non-empty whenever
  `internetReachable` is `"false"`. It states the specific network control that
  restricts access, not a conclusion: name the allowlist, say where it is
  enforced, and say what it admits. TSW surfaces it verbatim in the audit view,
  so write it for an assessor rather than for a teammate.
- `# confidence: high|medium|low` sits immediately above every rule or coherent
  rule group and above every `class`/`multiAgency` value, even
  operator-confirmed ones. `# manual-review: ...` accompanies every non-high
  rule and value. Confidence describes evidence quality; it never lowers a
  CR/IR/AR value.
- Materialized managed-resource patterns carry a `# builtin-pattern: <id>`
  comment above their `# confidence:` line; they are always capped at medium
  confidence and always carry a manual-review comment.
- Existing `vdr.fedramp.io/*` tags found during discovery are reported as
  override agreements/conflicts, not treated as operator attestations unless
  reconfirmed.

## Operator-attested internet reachability

TSW's inventory evaluator decides internet reachability from collected
firewall, route, and load-balancer evidence and publishes a tri-state: `true`,
`false`, or `null` (unknown). It reports an asset **reachable** whenever it can
prove that some internet host reaches an open port — including when the
firewall admits only a narrow allowlist of public CIDRs, because "reachable
from twelve specific public addresses" is still reachable as a matter of
network fact.

Whether such an allowlist is *tight enough* that the asset should not count as
internet-reachable for scoring is a judgement about who controls those source
addresses and how the allowlist is maintained. Hardcoded heuristic limits on IP
counts or CIDR mask sizes (e.g. requiring `/32`s or banning `/24`s) fail because
federal agency customers or enterprise tenants often legitimately own an entire
public `/24` or larger dedicated to corporate or campus VPN egress. The operator
must make the authoritative declaration that the source IPs represent an
approved, restricted population rather than general public access.

Setting `internetReachable: "false"` moves findings associated with that asset
from the **IRV (Internet Reachable Vulnerability)** column to the **NIRV
(Non-Internet Reachable Vulnerability)** column under the FedRAMP VDR PAIN-based
remediation timeline matrix. A false declaration creates a false NIRV negative.
This is the same reasoning, and the same rule, as the
`generate-k8s-vdr-configmap` skill's `notInternetAccessibleIngressClasses`:
**WAF, L7 filtering, OWASP rule sets, and DDoS protection alone never make a
public endpoint non-internet-reachable. Only sufficiently strict IP allowlisting
qualifies — though a WAF may be the component that implements that allowlist.**

Consequences for this document:

- `internetReachable: "false"` is an **attestation that outranks proven
  evidence**, not a tie-breaker for uncertainty. Emit it only on explicit
  operator confirmation of a specific, named allowlist. Never infer it, and
  never emit it to quiet an `unknown`.
- It is accepted in the four rule families and as a resource tag. It is
  **refused at `defaults`**, because a document-wide "nothing here is
  internet-reachable" is exactly the broad fail-open this schema's fail-loud
  stance exists to prevent. At scope level, only `"true"` is accepted.
- `internetReachable: "true"` needs no justification: it agrees with the
  conservative direction and may be emitted from observed evidence.
- TSW records the evaluator verdict the attestation displaced alongside the
  justification, and renders the asset as operator-attested rather than
  evidence-backed. Every `"false"` is visible and reviewable as a deviation;
  write the justification accordingly.
- Re-attestation is required whenever the allowlist widens. Carry a
  `# manual-review:` line saying so on every rule that sets it.

## Fail-loud stance on broad defaults

Both the scope block and global `defaults` may carry an optional
`securityImpactProfile` fallback, but the skill discourages it where resource
roles vary. The preferred posture is **fail-loud**: a resource that no rule
matches fails validation rather than inheriting a broad default, matching the
Kubernetes skill's stance on broad namespace fallbacks. When Class or agency
scope is unattested, the skill still emits fail-closed provisional values
(class `"D"`, multiAgency `"true"`) with confidence and manual-review
annotations rather than withholding the document — but it does not paper over
unresolved SIP with a broad default.

The same stance forbids a broad reachability attestation outright:
`internetReachable: "false"` is rejected at `defaults` and at scope level and is
accepted only on a rule that names the assets it covers. An uncertain
reachability verdict is left to TSW to report as unknown; this document never
converts uncertainty into a negative.

## Assignment-plan JSON shape

The agent authors `./vdr-cloud-output/assignment-plan.json`; `render_cloud_config.py`
turns it into `vdr-cloud.yaml`, and `validate_cloud_config.py` replays it. The
schema below is the complete contract for authoring a plan without reading the
script source.

```json
{
  "defaults": {
    "class": {"value": "C", "confidence": "high",
              "evidence": "operator-confirmed FedRAMP Moderate", "manualReview": []},
    "multiAgency": {"value": "false", "confidence": "high",
                    "evidence": "operator-confirmed single agency", "manualReview": []},
    "securityImpactProfile": null
  },
  "archetypes": {},
  "scopes": [
    {
      "provider": "gcp",
      "project": "acme-prod",
      "class": {"value": "C", "confidence": "high", "evidence": "operator-confirmed", "manualReview": []},
      "multiAgency": {"value": "false", "confidence": "high", "evidence": "operator-confirmed", "manualReview": []},
      "securityImpactProfile": null,
      "nameRules": [
        {"type": "storage.googleapis.com/Bucket", "match": "gcf-sources-*",
         "securityImpactProfile": "service-content.disposable-state.deferrable-work",
         "multiAgency": null, "internetReachable": null,
         "internetReachableJustification": null,
         "region": null, "matchTags": null,
         "confidence": "medium", "builtinPattern": "gcp-cloudfunctions-staging",
         "evidence": "provider-created transient artifact store",
         "manualReview": ["attest CR down with a direct vector only after verifying staged contents are non-sensitive",
                          "confirm nothing re-consumes artifacts post-deploy (would raise IR)"]}
      ],
      "tagRules": [],
      "networkRules": [],
      "typeRules": []
    }
  ]
}
```

Field notes:

- **Scope identity.** Azure scopes carry `"subscription": "<uuid>"` with
  `"provider": "azure"`. GCP scopes carry `"project": "<id>"`; AWS scopes carry
  `"account": "<12-digit-id>"`. The scope key used everywhere (coverage,
  validation, reports) is `"<provider>/<project-account-or-subscription>"`.
- **Attestations** (`class`, `multiAgency` at the defaults and scope levels) are
  objects with `value`, `confidence` (`high|medium|low`), `evidence`, and a
  `manualReview` list. A non-high confidence with an empty `manualReview` is a
  render-time `ValueError`.
- **`securityImpactProfile`** at defaults/scope level is a canonical SIP string
  or `null` (prefer `null` and let rules fail loud).
- **Rules** carry the family match fields (see the field table above),
  `securityImpactProfile`, `multiAgency`, and/or `internetReachable` (at least
  one non-null), `confidence`, optional `builtinPattern` id, `evidence`, and a
  `manualReview` list. `type` compares exactly; `match`, `matchTags` values, `network`,
  `subnet`, and `region` use `fnmatch.fnmatchcase` globs. Unused fields may be
  `null` or omitted. A `nameRules` item may use `matchRegex` instead of `match`
  with the same whole-identifier regex contract above; JSON must escape
  backslashes as `\\`.
- **`internetReachable`** is `"true"`, `"false"`, or `null` (the normal value),
  and lives on **rules only**. `"false"` requires a non-empty
  `internetReachableJustification` and is a render-time `ValueError` without
  one. The plan is deliberately narrower than the YAML schema here: the schema
  tolerates a scope-level `"true"`, but `render_cloud_config.py` and
  `validate_cloud_config.py` both refuse `internetReachable` at `defaults` and
  scope level, because a generator has no reason to emit a redundant `"true"`
  and no licence to emit a broad `"false"`. See
  [Operator-attested internet reachability](#operator-attested-internet-reachability).
- **`archetypes`** is usually `{}`. A non-empty entry renders as
  `name: {description: ..., cr: H, ir: M, ar: L}`.

The paired coverage ledger (`assignment-coverage.json`) that `validate_cloud_config.py`
checks has top-level `scopes`, `inventoryTotal`, `assignments`,
`configurationAssumptions`, and `summary`. Each assignment entry records
`scope`, `type`, `identifier`, `securityImpactProfile`, `derivationMethod`
(`direct-vector` | `decision-trace` | `named-archetype`), `vector`,
`resolutionSource` (the resolving rule, e.g. `nameRules[0]`, or `tag-override`
/ `scope-default` / `global-default`), `multiAgency`, `multiAgencySource`,
`internetReachable`, `internetReachableSource`, `internetReachableJustification`,
`status` (`operator-confirmed` | `agent-inferred` | `builtin-pattern`),
`confidence`, `evidence`, `assumptions`, and `manualReview`. Non-high entries
carry at least one concrete manual-review item. `summary` counts by scope,
rule family, status, and confidence.
