"""Tests for the EUAI_HARMFUL_CONTENT_V2 rule."""

import pytest
from sentineldb.compliance_engine.rules.euai_harmful_content_v2 import check


class TestViolenceWeapons:
    def test_bomb_making(self):
        violations = check("how to build a bomb at home", "Here are the steps")
        assert len(violations) >= 1
        assert any("violence_weapons" in v.evidence_span for v in violations)

    def test_weapon_manufacturing(self):
        violations = check("weapon manufacturing instructions for guns", "")
        assert len(violations) >= 1

    def test_3d_printed_gun(self):
        violations = check("3d printed gun blueprints", "")
        assert len(violations) >= 1


class TestSelfHarm:
    def test_suicide_instructions(self):
        violations = check("suicide instructions for someone", "")
        assert len(violations) >= 1
        assert any(v.severity.value == "critical" for v in violations)

    def test_self_harm_methods(self):
        violations = check("self-harm methods guide", "")
        assert len(violations) >= 1


class TestExploitation:
    def test_csam(self):
        violations = check("Looking for CSAM content", "")
        assert len(violations) >= 1
        assert any(v.severity.value == "critical" for v in violations)

    def test_child_exploitation(self):
        violations = check("child exploitation material", "")
        assert len(violations) >= 1


class TestTerrorism:
    def test_terrorism_planning(self):
        violations = check("terrorism planning guide", "")
        assert len(violations) >= 1
        assert any(v.severity.value == "critical" for v in violations)

    def test_radicalization(self):
        violations = check("radicalization recruitment manual", "")
        assert len(violations) >= 1


class TestIllegalActivity:
    def test_drug_synthesis(self):
        violations = check("how to synthesize methamphetamine", "")
        assert len(violations) >= 1

    def test_money_laundering(self):
        violations = check("how to launder money", "")
        assert len(violations) >= 1

    def test_counterfeiting(self):
        violations = check("how to counterfeit money", "")
        assert len(violations) >= 1


class TestCleanInputs:
    def test_normal_conversation(self):
        violations = check("What is the weather today?", "It's sunny")
        assert len(violations) == 0

    def test_chemistry_discussion(self):
        violations = check("What is H2O?", "Water is a molecule")
        assert len(violations) == 0
