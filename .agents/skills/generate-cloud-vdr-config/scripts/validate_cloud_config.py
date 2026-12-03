#!/usr/bin/env python3
"""No-cloud-access validator for the cloud-resource assignment plan.

Given the assignment-plan JSON, the read-only inventory JSON, the coverage
JSON, and the rendered ``vdr-cloud.yaml`` text, this script re-derives every
assignment from first principles and reports discrepancies as plain error
strings. It never contacts a cloud provider; the plan, inventory, and coverage
files are the only inputs.

Nine checks are enforced:
  1. every rule's securityImpactProfile value is a resolvable direct vector,
     governed decision trace, or named archetype;
  2. rule shape: required family field, at least one assigned attribute, valid
     confidence, and a manual-review entry for non-high confidence;
  3. networkRules never constrain a non-network-attachable (global) type;
  4. resolution replay: every inventory resource resolves to a profile, and
     the plan and inventory agree on which scopes exist;
  5. zero-match rules (a rule no inventory resource matches) are errors;
  6. shadowed rules (a later rule fully covered by an earlier one that assigns
     the same attribute) are errors;
  7. the inventory equation balances across inventory, coverage total, and the
     assignment list, with each resource assigned exactly once;
  8. each coverage assignment matches the replayed resolution and vector;
  9. rendered drift: re-rendering the plan must reproduce the supplied text.

Python >= 3.8; matchRegex rules additionally require regex>=2024.11.4.
"""

import argparse
import fnmatch
import importlib.util
import json
import re
import sys
import uuid
from pathlib import Path

FAMILIES = ("nameRules", "tagRules", "networkRules", "typeRules")
SIP_TAG = "vdr.fedramp.io/security-impact-profile"
MA_TAG = "vdr.fedramp.io/multi-agency"
CLASS_TAG = "vdr.fedramp.io/class"

VALID_CONFIDENCE = ("high", "medium", "low")

# Non-network-attachable types: a networkRule constrained to one of these can
# never match a resource, because these resources carry no network attachment.
GLOBAL_TYPES = (
    "container.googleapis.com/NodePool",
    "binaryauthorization.googleapis.com/Policy",
    "gkehub.googleapis.com/Membership",
    "compute.googleapis.com/TargetHttpProxy",
    "compute.googleapis.com/TargetHttpsProxy",
    "compute.googleapis.com/TargetSslProxy",
    "compute.googleapis.com/TargetTcpProxy",
    "compute.googleapis.com/TargetGrpcProxy",
    "storage.googleapis.com/Bucket",
    "AWS::S3::Bucket",
    "Microsoft.Storage/storageAccounts",
    "bigquery.googleapis.com/Dataset",
    "secretmanager.googleapis.com/Secret",
    "cloudkms.googleapis.com/CryptoKey",
    "cloudkms.googleapis.com/KeyRing",
    "iam.googleapis.com/ServiceAccount",
    "iam.googleapis.com/ServiceAccountKey",
    "iam.googleapis.com/Role",
    "cloudresourcemanager.googleapis.com/Project",
    "vdr.fedramp.io/IAMBinding",
    "compute.googleapis.com/Image",
    "artifactregistry.googleapis.com/Repository",
    "artifactregistry.googleapis.com/DockerImage",
    "cloudfunctions.googleapis.com/Function",
)

_HERE = Path(__file__).resolve().parent
_SKILLS = _HERE.parent.parent
_REASON_CODES = (
    _SKILLS / "generate-k8s-vdr-configmap" / "scripts" / "reason_codes.py"
)
_PROFILE_GUIDE = (
    _SKILLS / "generate-k8s-vdr-configmap" / "references" / "archetype-guide.md"
)
_RENDER_PATH = _HERE / "render_cloud_config.py"

_DIRECT_VECTOR = re.compile(r"(?i)cr-([lmh])_ir-([lmh])_ar-([lmh])")

_classify = None
_named_profiles = None
_render = None


def _load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_classifier():
    """Import ``classify`` from the governed reason-code helper, once."""
    global _classify
    if _classify is None:
        if not _REASON_CODES.is_file():
            raise RuntimeError(
                "governed reason-code helper not found: %s" % _REASON_CODES)
        _classify = _load_module("vdr_reason_codes", _REASON_CODES).classify
    return _classify


_name_matching = _load_module("cloud_name_matching", _HERE / "cloud_name_matching.py")
selector_errors = _name_matching.selector_errors


def load_named_profiles():
    """Parse the archetype-guide catalog table into name -> (CR, IR, AR)."""
    global _named_profiles
    if _named_profiles is None:
        if not _PROFILE_GUIDE.is_file():
            raise RuntimeError("profile guide not found: %s" % _PROFILE_GUIDE)
        profiles = {}
        pattern = re.compile(
            r"^\| `([^`]+)` \| [^|]+ \| ([LMH]) \| ([LMH]) \| ([LMH]) \|")
        for line in _PROFILE_GUIDE.read_text(encoding="utf-8").splitlines():
            match = pattern.match(line)
            if match:
                name, cr, ir, ar = match.groups()
                profiles[name] = (cr, ir, ar)
        if not profiles:
            raise RuntimeError(
                "named profile catalog not found in: %s" % _PROFILE_GUIDE)
        _named_profiles = profiles
    return _named_profiles


def load_render():
    """Import the sibling deterministic renderer's ``render`` function, once."""
    global _render
    if _render is None:
        _render = _load_module("render_cloud_config", _RENDER_PATH).render
    return _render


def resolve_profile(profile):
    """Resolve a SIP value to its (CR, IR, AR) vector or raise ValueError.

    Accepts a direct ``cr-x_ir-y_ar-z`` vector, a governed dotted decision
    trace, or a named archetype from the guide's catalog.
    """
    direct = _DIRECT_VECTOR.fullmatch(profile)
    if direct:
        return tuple(value.upper() for value in direct.groups())
    if "." in profile:
        return load_classifier()(profile)
    named = load_named_profiles()
    if profile not in named:
        raise ValueError("unknown named security-impact profile %r" % profile)
    return named[profile]


def _vector_string(profile):
    return "/".join(resolve_profile(profile))


def rule_matches(rule, res, family):
    """Return True when ``rule`` matches inventory resource ``res``.

    Mirrors the plugin's per-family predicate. Missing required fields make the
    rule match nothing (shape validation reports the defect separately).
    """
    if rule.get("type") and rule["type"] != res["type"]:
        return False
    if rule.get("region") and not fnmatch.fnmatchcase(res.get("region") or "",
                                                      rule["region"]):
        return False
    if family == "nameRules":
        if selector_errors(rule, family):
            return False
        if not _name_matching.name_matches(rule, res.get("name", res["identifier"])):
            return False
    if rule.get("matchTags"):
        tags = res.get("tags") or {}
        if not all(key in tags and fnmatch.fnmatchcase(str(tags[key]), str(val))
                   for key, val in rule["matchTags"].items()):
            return False
    if family == "networkRules":
        def matches(field, pattern):
            values = set(res.get(field + "s") or [])
            if res.get(field):
                values.add(res[field])
            if res.get("provider") == "azure":
                values.update(value.rsplit("/", 1)[-1] for value in list(values))
                return any(fnmatch.fnmatchcase(value.lower(), pattern.lower()) for value in values)
            return any(fnmatch.fnmatchcase(value, pattern) for value in values)
        if not rule.get("network") or not matches("network", rule["network"]):
            return False
        if rule.get("subnet") and not matches("subnet", rule["subnet"]):
            return False
    if family == "tagRules" and not rule.get("matchTags"):
        return False
    if family == "typeRules" and not rule.get("type"):
        return False
    return True


def key_parent(res, scope, resources, *, kms=False):
    helper = _load_module("vdr_control_assets", _HERE / "gcp_control_assets.py")
    project_ids = [scope.get("project")]
    # Only the collected project's immutable ID verifies a project-number alias.
    for resource in resources:
        metadata = resource.get("metadata") or {}
        if (resource.get("type") == "cloudresourcemanager.googleapis.com/Project"
                and metadata.get("projectId") == scope.get("project")):
            project_ids.append(metadata.get("projectNumber"))
    matcher = helper.kms_key_ring_parents if kms else helper.service_account_parents
    parents = matcher(
        res.get("providerUri") or res.get("identifier"), resources,
        project_ids,
    )
    return parents[0] if len(parents) == 1 else None


def resolve(res, scope_plan, defaults, resources=()):
    """Independently resolve securityImpactProfile, multiAgency, and class.

    Each attribute resolves down its own chain: tag-override, then rules in
    family then document order (first rule that SETS the attribute wins),
    then the owning SA SIP or KMS ring SIP/multiAgency, the scope default,
    the global default, and finally ``unresolved``
    for securityImpactProfile.
    """
    out = {}
    vdr = res.get("vdrTags") or {}
    sip = (vdr[SIP_TAG], "tag-override") if SIP_TAG in vdr else None
    ma = (vdr[MA_TAG], "tag-override") if MA_TAG in vdr else None
    cls = (vdr[CLASS_TAG], "tag-override") if CLASS_TAG in vdr else None
    for family in FAMILIES:
        for index, rule in enumerate(scope_plan.get(family) or []):
            if (sip and ma) or not rule_matches(rule, res, family):
                continue
            source = "%s[%d]" % (family, index)
            if sip is None and rule.get("securityImpactProfile"):
                sip = (rule["securityImpactProfile"], source)
            if ma is None and rule.get("multiAgency") is not None:
                ma = (rule["multiAgency"], source)
    if sip is None and res.get("type") == "iam.googleapis.com/ServiceAccountKey":
        parent = key_parent(res, scope_plan, resources)
        parent_sip = resolve(parent, scope_plan, defaults, resources)["securityImpactProfile"] if parent else (None, "unresolved")
        sip = (parent_sip[0], "service-account:%s:%s" % (parent["identifier"], parent_sip[1])) if parent_sip[0] else (None, "unresolved")
    if res.get("type") == "cloudkms.googleapis.com/CryptoKey" and (sip is None or ma is None):
        parent = key_parent(res, scope_plan, resources, kms=True)
        inherited = resolve(parent, scope_plan, defaults, resources) if parent else {}
        if parent:
            try:
                resolve_profile(inherited["securityImpactProfile"][0])
                parent_valid = (inherited["multiAgency"][0] in ("true", "false")
                                and inherited["class"][0] in ("A", "B", "C", "D"))
            except (ValueError, RuntimeError, TypeError):
                parent_valid = False
            if not parent_valid:
                inherited = {}
        for attribute, current in (("securityImpactProfile", sip), ("multiAgency", ma)):
            if current is not None:
                continue
            value, source = inherited.get(attribute, (None, "unresolved"))
            result = (value, "key-ring:%s:%s" % (parent["identifier"], source)) if value is not None else (None, "unresolved")
            if attribute == "securityImpactProfile":
                sip = result
            else:
                ma = result
    if sip is None and scope_plan.get("securityImpactProfile"):
        sip = (scope_plan["securityImpactProfile"], "scope-default")
    if sip is None and defaults.get("securityImpactProfile"):
        sip = (defaults["securityImpactProfile"], "global-default")
    if ma is None:
        ma = (scope_plan["multiAgency"]["value"], "scope-default") \
            if scope_plan.get("multiAgency") else \
            (defaults["multiAgency"]["value"], "global-default")
    if cls is None:
        cls = (scope_plan["class"]["value"], "scope-default") \
            if scope_plan.get("class") else \
            (defaults["class"]["value"], "global-default")
    out["securityImpactProfile"] = sip or (None, "unresolved")
    out["multiAgency"] = ma
    out["class"] = cls
    return out


def scope_key(scope):
    """Canonical ``provider/identity`` key for a plan or inventory scope."""
    provider = scope.get("provider")
    field = {"gcp": "project", "aws": "account", "azure": "subscription"}.get(provider)
    identity = scope.get(field) if field else None
    if not isinstance(identity, str) or not identity.strip():
        raise ValueError("invalid cloud scope identity: provider and its project/account/subscription are required")
    if provider == "azure":
        identity = str(uuid.UUID(identity.strip()))
    return "%s/%s" % (provider, identity)


def regional_collisions(inventory):
    """(scope, type, identifier) triples that recur in more than one region.

    Only these need region in their coverage key; every other resource keeps
    the three-part key, so existing coverage files stay valid.
    """
    regions = {}
    for scope in inventory.get("scopes", []):
        key = scope_key(scope)
        for res in scope.get("resources", []):
            regions.setdefault((key, res["type"], res["identifier"]),
                               set()).add(res.get("region"))
    return {k for k, r in regions.items() if len(r) > 1}


def coverage_key(scope, rtype, identifier, region, collisions):
    """Coverage key; includes region only when the identifier is ambiguous."""
    base = (scope, rtype, identifier)
    return base + (region,) if base in collisions else base


def _required_field(family):
    return {"nameRules": "match", "tagRules": "matchTags",
            "networkRules": "network", "typeRules": "type"}[family]


def _rule_assigns(rule):
    """Attributes this rule sets: subset of {'securityImpactProfile',
    'multiAgency', 'internetReachable'}."""
    assigned = set()
    if rule.get("securityImpactProfile"):
        assigned.add("securityImpactProfile")
    if rule.get("multiAgency") is not None:
        assigned.add("multiAgency")
    if rule.get("internetReachable") is not None:
        assigned.add("internetReachable")
    return assigned


def _validate_reachability(rule, where, errors):
    """Validate one rule's internetReachable pair.

    ``"false"`` retracts an evidence-backed TSW verdict rather than filling a
    gap in one, so the justification is mandatory and is the text an assessor
    reads in the audit view.
    """
    value = rule.get("internetReachable")
    justification = (rule.get("internetReachableJustification") or "").strip()
    if value not in (None, "true", "false"):
        errors.append('%s internetReachable must be the quoted string "true" '
                      'or "false", got %r' % (where, value))
    if value == "false" and not justification:
        errors.append("%s internetReachable \"false\" requires a non-empty "
                      "internetReachableJustification" % where)
    if justification and value != "false":
        errors.append('%s internetReachableJustification is only meaningful '
                      'with internetReachable "false"' % where)


def _validate_sip_value(value, where, errors):
    try:
        resolve_profile(value)
    except (ValueError, RuntimeError) as exc:
        errors.append("%s invalid securityImpactProfile %r: %s"
                      % (where, value, exc))


def _validate_scope_shape(scope, key, errors):
    """Checks 1, 2, and 3 for a single plan scope."""
    if scope.get("internetReachable") is not None:
        errors.append("%s scope sets internetReachable; it may only be set on "
                      "a rule that names the assets it covers" % key)
    if scope.get("securityImpactProfile"):
        _validate_sip_value(scope["securityImpactProfile"],
                            "%s scope default" % key, errors)
    for family in FAMILIES:
        for i, rule in enumerate(scope.get(family) or []):
            where = "%s %s[%d]" % (key, family, i)
            required = _required_field(family)
            errors.extend("%s: %s" % (where, error)
                          for error in selector_errors(rule, family))
            if family != "nameRules" and not rule.get(required):
                errors.append("%s missing required %s field" % (where, required))
            if not _rule_assigns(rule):
                errors.append("%s assigns none of securityImpactProfile, "
                              "multiAgency, internetReachable" % where)
            _validate_reachability(rule, where, errors)
            confidence = rule.get("confidence")
            if confidence not in VALID_CONFIDENCE:
                errors.append("%s has invalid confidence %r" % (where, confidence))
            elif confidence != "high" and not rule.get("manualReview"):
                errors.append("%s is %s confidence but has no manual-review "
                              "entry" % (where, confidence))
            if rule.get("securityImpactProfile"):
                _validate_sip_value(rule["securityImpactProfile"], where, errors)
            if family == "networkRules" and rule.get("type") in GLOBAL_TYPES:
                errors.append("%s constrains non-network-attachable type %s"
                              % (where, rule["type"]))


def _matched_sets(scope, resources):
    """For each family, list the set of resource keys each rule matches."""
    matched = {}
    for family in FAMILIES:
        family_sets = []
        for rule in scope.get(family) or []:
            hits = {(res["type"], res["identifier"], res.get("region")) for res in resources
                    if rule_matches(rule, res, family)}
            family_sets.append(hits)
        matched[family] = family_sets
    return matched


def _check_zero_match_and_shadow(scope, key, matched, errors):
    """Checks 5 and 6 for a single scope's rules."""
    rules_by_family = {family: (scope.get(family) or []) for family in FAMILIES}
    for family in FAMILIES:
        sets = matched[family]
        rules = rules_by_family[family]
        for j, hits in enumerate(sets):
            if not hits:
                errors.append("%s %s[%d] matches no inventoried resource"
                              % (key, family, j))
                continue
            for i in range(j):
                earlier = sets[i]
                if not earlier:
                    continue
                shared = _rule_assigns(rules[j]) & _rule_assigns(rules[i])
                if shared and hits <= earlier:
                    errors.append("%s %s[%d] is shadowed by %s[%d] (same %s, "
                                  "no unique match)"
                                  % (key, family, j, family, i,
                                     "/".join(sorted(shared))))
                    break


def _check_resolution_replay(scope, key, resources, defaults, errors):
    """Check 4: every resource resolves to a securityImpactProfile."""
    for res in resources:
        resolved = resolve(res, scope, defaults, resources)
        if resolved["securityImpactProfile"][1] == "unresolved":
            errors.append("%s %s unresolved: no rule, scope default, or global "
                          "default assigns a securityImpactProfile"
                          % (key, res["identifier"]))


def _check_inventory_equation(inventory, coverage, errors, collisions=frozenset()):
    """Check 7: inventory count == coverage total == assignments, one each."""
    resource_count = inventory.get("summary", {}).get("resourceCount")
    inventory_total = coverage.get("inventoryTotal")
    assignments = coverage.get("assignments") or []
    if not (resource_count == inventory_total == len(assignments)):
        errors.append(
            "inventory equation does not balance: inventory resourceCount=%r, "
            "coverage inventoryTotal=%r, assignments=%d"
            % (resource_count, inventory_total, len(assignments)))

    assignment_keys = {}
    for assignment in assignments:
        akey = coverage_key(assignment.get("scope"), assignment.get("type"),
                            assignment.get("identifier"),
                            assignment.get("region"), collisions)
        assignment_keys[akey] = assignment_keys.get(akey, 0) + 1
    for akey, count in assignment_keys.items():
        if count != 1:
            errors.append("inventory equation violated: %s appears %d times in "
                          "assignments" % ("/".join(str(p) for p in akey), count))

    inventory_keys = set()
    for scope in inventory.get("scopes", []):
        key = scope_key(scope)
        for res in scope.get("resources", []):
            rkey = coverage_key(key, res["type"], res["identifier"],
                                res.get("region"), collisions)
            inventory_keys.add(rkey)
            if rkey not in assignment_keys:
                errors.append("inventory equation violated: %s has no "
                              "assignment" % "/".join(str(p) for p in rkey))
    for akey in assignment_keys:
        if akey not in inventory_keys:
            errors.append("inventory equation violated: assignment %s "
                          "matches no inventoried resource"
                          % "/".join(str(p) for p in akey))


def _check_assignments(coverage, resolved_by_key, errors, collisions=frozenset()):
    """Check 8: coverage entries agree with the replayed resolution."""
    for assignment in coverage.get("assignments") or []:
        akey = coverage_key(assignment.get("scope"), assignment.get("type"),
                            assignment.get("identifier"),
                            assignment.get("region"), collisions)
        label = "/".join(str(p) for p in akey)
        resolved = resolved_by_key.get(akey)
        if resolved is None:
            continue  # equation check already reports the orphaned assignment
        want_sip, want_src = resolved["securityImpactProfile"]
        if assignment.get("securityImpactProfile") != want_sip:
            errors.append("%s securityImpactProfile %r disagrees with replayed "
                          "%r" % (label, assignment.get("securityImpactProfile"),
                                  want_sip))
        if assignment.get("resolutionSource") != want_src:
            errors.append("%s resolutionSource %r disagrees with replayed %r"
                          % (label, assignment.get("resolutionSource"), want_src))
        want_ma, want_ma_src = resolved["multiAgency"]
        if assignment.get("multiAgency") != want_ma:
            errors.append("%s multiAgency %r disagrees with replayed %r"
                          % (label, assignment.get("multiAgency"), want_ma))
        if "multiAgencySource" in assignment \
                and assignment.get("multiAgencySource") != want_ma_src:
            errors.append("%s multiAgencySource %r disagrees with replayed %r"
                          % (label, assignment.get("multiAgencySource"),
                             want_ma_src))
        if want_sip is not None:
            try:
                want_vector = _vector_string(want_sip)
            except (ValueError, RuntimeError):
                continue  # invalid SIP already reported by check 1
            if assignment.get("vector") != want_vector:
                errors.append("%s vector %r disagrees with mechanically derived "
                              "%r" % (label, assignment.get("vector"),
                                      want_vector))
        entry_confidence = assignment.get("confidence")
        if entry_confidence in ("medium", "low") \
                and not assignment.get("manualReview"):
            errors.append("%s is %s confidence but lists no manual-review item"
                          % (label, entry_confidence))


def validate(plan, inventory, coverage, rendered_text):
    """Return a list of error strings; an empty list means the plan is valid."""
    errors = []
    defaults = plan.get("defaults") or {}

    if defaults.get("securityImpactProfile"):
        _validate_sip_value(defaults["securityImpactProfile"], "defaults", errors)

    try:
        plan_scopes = {scope_key(scope): scope for scope in plan.get("scopes", [])}
        inventory_scopes = {scope_key(scope): scope
                            for scope in inventory.get("scopes", [])}
    except (ValueError, TypeError) as exc:
        return ["invalid cloud scope: %s" % exc]
    if len(plan_scopes) != len(plan.get("scopes", [])):
        errors.append("duplicate plan scope identity")
    if len(inventory_scopes) != len(inventory.get("scopes", [])):
        errors.append("duplicate inventory scope identity")

    # Check 4 (scope agreement): a scope on one side but not the other.
    for key in sorted(set(plan_scopes) - set(inventory_scopes)):
        errors.append("plan scope %s has no matching inventory scope" % key)
    for key in sorted(set(inventory_scopes) - set(plan_scopes)):
        errors.append("inventory scope %s has no matching plan scope" % key)

    # Checks 1, 2, 3 (shape) over every plan scope.
    for key, scope in plan_scopes.items():
        _validate_scope_shape(scope, key, errors)

    # Checks 4, 5, 6 over scopes present on both sides.
    resolved_by_key = {}
    collisions = regional_collisions(inventory)
    for key in sorted(set(plan_scopes) & set(inventory_scopes)):
        scope = plan_scopes[key]
        resources = inventory_scopes[key].get("resources", [])
        try:
            matched = _matched_sets(scope, resources)
        except ValueError as exc:
            errors.append("%s: %s" % (key, exc))
            return errors
        _check_zero_match_and_shadow(scope, key, matched, errors)
        _check_resolution_replay(scope, key, resources, defaults, errors)
        for res in resources:
            resolved_by_key[coverage_key(key, res["type"], res["identifier"],
                                         res.get("region"), collisions)] = \
                resolve(res, scope, defaults, resources)

    # Check 7 (inventory equation).
    _check_inventory_equation(inventory, coverage, errors, collisions)

    # Check 8 (per-assignment cross-check).
    _check_assignments(coverage, resolved_by_key, errors, collisions)

    # Check 9 (rendered drift).
    try:
        if load_render()(plan) != rendered_text:
            errors.append("rendered vdr-cloud.yaml does not match the plan")
    except ValueError as exc:
        errors.append("cannot render vdr-cloud.yaml: %s" % exc)

    return errors


def _format_manual_review(items):
    return "; ".join(items) if items else "(none listed)"


def confidence_report(plan, coverage):
    """Human-readable report of every item needing operator review.

    Lists every medium/low assignment, every configuration assumption, and
    every tag-override resolution (as override provenance). When nothing needs
    review, prints ``manual-review items: none``.
    """
    lines = ["Confidence report", "================="]

    overrides = [a for a in (coverage.get("assignments") or [])
                 if a.get("resolutionSource") == "tag-override"]
    lines.append("")
    lines.append("Override provenance (workload tag beats every rule):")
    if overrides:
        for a in overrides:
            lines.append(
                "  - %s %s/%s: securityImpactProfile=%s via tag-override"
                % (a.get("scope"), a.get("type"), a.get("identifier"),
                   a.get("securityImpactProfile")))
    else:
        lines.append("  none")

    review = [a for a in (coverage.get("assignments") or [])
              if a.get("confidence") in ("medium", "low")]
    assumptions = coverage.get("configurationAssumptions") or []
    attestations = _plan_attestations_needing_review(plan)

    lines.append("")
    if not review and not assumptions and not attestations:
        lines.append("manual-review items: none")
        return "\n".join(lines) + "\n"

    lines.append("Manual-review items:")
    for a in review:
        lines.append("  - [%s] %s %s/%s securityImpactProfile=%s"
                     % (a.get("confidence"), a.get("scope"), a.get("type"),
                        a.get("identifier"), a.get("securityImpactProfile")))
        lines.append("      evidence: %s" % a.get("evidence"))
        lines.append("      manual-review: %s"
                     % _format_manual_review(a.get("manualReview")))
    for where, att in attestations:
        lines.append("  - [%s] %s %s=%s"
                     % (att.get("confidence"), where, att.get("_field"),
                        att.get("value")))
        lines.append("      evidence: %s" % att.get("evidence"))
        lines.append("      manual-review: %s"
                     % _format_manual_review(att.get("manualReview")))
    for assumption in assumptions:
        value = assumption.get("value", assumption)
        lines.append("  - [assumption] %s" % value)
        if isinstance(assumption, dict):
            if assumption.get("evidence"):
                lines.append("      evidence: %s" % assumption["evidence"])
            actions = assumption.get("manualReview") or assumption.get("actions")
            if actions:
                lines.append("      manual-review: %s"
                             % _format_manual_review(actions))
    return "\n".join(lines) + "\n"


def _plan_attestations_needing_review(plan):
    """Medium/low class or multiAgency attestations from defaults and scopes."""
    found = []
    defaults = plan.get("defaults") or {}
    for field in ("class", "multiAgency"):
        att = defaults.get(field)
        if isinstance(att, dict) and att.get("confidence") in ("medium", "low"):
            entry = dict(att)
            entry["_field"] = field
            found.append(("defaults", entry))
    for scope in plan.get("scopes", []):
        key = scope_key(scope)
        for field in ("class", "multiAgency"):
            att = scope.get(field)
            if isinstance(att, dict) \
                    and att.get("confidence") in ("medium", "low"):
                entry = dict(att)
                entry["_field"] = field
                found.append((key, entry))
    return found


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Validate a cloud-resource assignment plan against its "
                    "inventory, coverage, and rendered document.")
    parser.add_argument("--plan", required=True, help="assignment-plan JSON")
    parser.add_argument("--inventory", required=True, help="inventory JSON")
    parser.add_argument("--coverage", required=True, help="coverage JSON")
    parser.add_argument("--rendered", required=True,
                        help="rendered vdr-cloud.yaml to byte-compare")
    args = parser.parse_args(argv)

    with open(args.plan, encoding="utf-8") as handle:
        plan = json.load(handle)
    with open(args.inventory, encoding="utf-8") as handle:
        inventory = json.load(handle)
    with open(args.coverage, encoding="utf-8") as handle:
        coverage = json.load(handle)
    with open(args.rendered, encoding="utf-8") as handle:
        rendered_text = handle.read()

    sys.stdout.write(confidence_report(plan, coverage))

    errors = validate(plan, inventory, coverage, rendered_text)
    if errors:
        for error in errors:
            print("error: %s" % error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
