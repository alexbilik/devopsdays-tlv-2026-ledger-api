package lab.gate

import rego.v1

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

good_build_identity := {
	"kind": "build-identity",
	"verified": true,
	"signer": "test",
	"predicate": {"signatureVerified": true, "tree": "abc123"},
}

good_unit_test := {
	"kind": "unit-test",
	"verified": true,
	"signer": "test",
	"predicate": {"failed": 0, "passed": 10},
}

good_security_scan := {
	"kind": "security-scan",
	"verified": true,
	"signer": "test",
	"predicate": {"critical": 0, "high": 2},
}

base_dev_input := {
	"stage": "DEV",
	"expected_tree": "abc123",
	"evidence": [good_build_identity, good_unit_test],
}

base_staging_input := {
	"stage": "STAGING",
	"expected_tree": "abc123",
	"evidence": [good_build_identity, good_unit_test, good_security_scan],
}

# ---------------------------------------------------------------------------
# allow
# ---------------------------------------------------------------------------

test_allow_dev if {
	allow with input as base_dev_input
}

test_allow_staging if {
	allow with input as base_staging_input
}

# ---------------------------------------------------------------------------
# deny: no verified build-identity evidence
# ---------------------------------------------------------------------------

test_deny_no_build_identity if {
	deny["no verified build-identity evidence"] with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [good_unit_test],
	}
}

test_allow_with_build_identity if {
	not deny["no verified build-identity evidence"] with input as base_dev_input
}

# ---------------------------------------------------------------------------
# deny: build-identity signature not verified
# ---------------------------------------------------------------------------

test_deny_signature_not_verified if {
	deny["build-identity signature not verified"] with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [{
			"kind": "build-identity",
			"verified": true,
			"signer": "test",
			"predicate": {"signatureVerified": false, "tree": "abc123"},
		}, good_unit_test],
	}
}

test_allow_signature_verified if {
	not deny["build-identity signature not verified"] with input as base_dev_input
}

# ---------------------------------------------------------------------------
# deny: build-identity belongs to different content
# ---------------------------------------------------------------------------

test_deny_wrong_tree if {
	deny["build-identity belongs to different content"] with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [{
			"kind": "build-identity",
			"verified": true,
			"signer": "test",
			"predicate": {"signatureVerified": true, "tree": "different"},
		}, good_unit_test],
	}
}

test_allow_correct_tree if {
	not deny["build-identity belongs to different content"] with input as base_dev_input
}

# ---------------------------------------------------------------------------
# deny: no verified unit-test evidence
# ---------------------------------------------------------------------------

test_deny_no_unit_test if {
	deny["no verified unit-test evidence"] with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [good_build_identity],
	}
}

test_allow_with_unit_test if {
	not deny["no verified unit-test evidence"] with input as base_dev_input
}

# ---------------------------------------------------------------------------
# deny: unit tests have failures
# ---------------------------------------------------------------------------

test_deny_unit_test_failures if {
	deny["unit tests have failures"] with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, {
			"kind": "unit-test",
			"verified": true,
			"signer": "test",
			"predicate": {"failed": 3, "passed": 7},
		}],
	}
}

test_allow_unit_test_no_failures if {
	not deny["unit tests have failures"] with input as base_dev_input
}

# ---------------------------------------------------------------------------
# deny: no verified security-scan evidence (STAGING only)
# ---------------------------------------------------------------------------

test_deny_no_scan_staging if {
	deny["no verified security-scan evidence"] with input as {
		"stage": "STAGING",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test],
	}
}

test_allow_no_scan_dev if {
	not deny["no verified security-scan evidence"] with input as base_dev_input
}

# ---------------------------------------------------------------------------
# deny: security scan has critical findings (STAGING only)
# ---------------------------------------------------------------------------

test_deny_critical_findings if {
	deny["security scan has critical findings"] with input as {
		"stage": "STAGING",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test, {
			"kind": "security-scan",
			"verified": true,
			"signer": "test",
			"predicate": {"critical": 1, "high": 0},
		}],
	}
}

test_allow_no_critical_findings if {
	not deny["security scan has critical findings"] with input as base_staging_input
}
