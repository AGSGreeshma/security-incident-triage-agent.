"""The tool registry, the dry-run default, and the protected-asset list.

``test_respond_approval_gate.py`` covers what a tool does with and without a
capability token. This module covers the surface around that: argument
validation, what a dry run reports, the sandbox's bookkeeping, and the
name-matching the protected list depends on.

The recurring theme is that a tool never raises. A containment tool that
throws can abort a response half-way through, leaving an incident partly
contained and an analyst with no record of which half - so every refusal comes
back as a ``ToolResult`` carrying an error.
"""

from __future__ import annotations

import pytest

from triage.respond.protected import (
    NOT_PROTECTED,
    ProtectedAssets,
    ProtectionReason,
    require_senior,
)
from triage.respond.sandbox import Sandbox
from triage.respond.tools import (
    Reversibility,
    TargetKind,
    ToolArgumentError,
    ToolName,
    canonical_arguments,
    describe,
    parse_arguments,
    registry,
    run,
    tool_names,
)


class TestTheRegistry:
    def test_it_holds_exactly_the_four_tools_the_brief_names(self) -> None:
        assert set(tool_names()) == {
            "block_ip",
            "isolate_host",
            "disable_user",
            "revoke_sessions",
        }

    def test_every_tool_has_a_spec(self) -> None:
        assert len(registry()) == 4
        for spec in registry():
            assert spec.summary
            assert spec.argument_schema.get("properties")

    def test_each_spec_declares_its_reversibility(self) -> None:
        kinds = {spec.name: spec.reversibility for spec in registry()}
        assert kinds[ToolName.BLOCK_IP] is Reversibility.REVERSIBLE
        assert kinds[ToolName.ISOLATE_HOST] is Reversibility.REVERSIBLE_WITH_DISRUPTION

    def test_each_spec_declares_its_target_kind(self) -> None:
        kinds = {spec.name: spec.target_kind for spec in registry()}
        assert kinds[ToolName.BLOCK_IP] is TargetKind.IP
        assert kinds[ToolName.ISOLATE_HOST] is TargetKind.HOST
        assert kinds[ToolName.DISABLE_USER] is TargetKind.USER
        assert kinds[ToolName.REVOKE_SESSIONS] is TargetKind.USER

    def test_describe_returns_the_spec(self) -> None:
        assert describe(ToolName.BLOCK_IP).name is ToolName.BLOCK_IP

    def test_the_prompt_line_names_the_target_kind(self) -> None:
        line = describe(ToolName.DISABLE_USER).prompt_line()
        assert "disable_user" in line
        assert "user" in line


class TestArgumentValidation:
    @pytest.mark.parametrize(
        ("tool", "arguments"),
        [
            (ToolName.BLOCK_IP, {"ip": "185.220.101.47", "reason": "c2"}),
            (ToolName.ISOLATE_HOST, {"hostname": "ws-fin-07", "reason": "malware"}),
            (ToolName.DISABLE_USER, {"username": "j.rivera", "reason": "abuse"}),
            (ToolName.REVOKE_SESSIONS, {"username": "j.rivera", "reason": "theft"}),
        ],
    )
    def test_valid_arguments_parse(self, tool: ToolName, arguments: dict) -> None:
        parsed = parse_arguments(tool, arguments)
        assert parsed.target  # type: ignore[union-attr]

    @pytest.mark.parametrize(
        "value", ["not-an-ip", "", "999.1.1.1", "185.220.101", "::gg", "10.0.0.1/24"]
    )
    def test_a_malformed_ip_is_refused(self, value: str) -> None:
        with pytest.raises(ToolArgumentError):
            parse_arguments(ToolName.BLOCK_IP, {"ip": value, "reason": "x"})

    @pytest.mark.parametrize("value", ["127.0.0.1", "0.0.0.0", "224.0.0.1"])
    def test_an_address_that_is_not_a_routable_host_is_refused(self, value: str) -> None:
        """Blocking loopback or a multicast group is never the right action.

        Refused in the argument model rather than the protected list, because
        it is not a policy choice about this estate - it is meaningless
        anywhere.
        """
        with pytest.raises(ToolArgumentError):
            parse_arguments(ToolName.BLOCK_IP, {"ip": value, "reason": "x"})

    @pytest.mark.parametrize("value", ["", "a b", "host!", "-leading", "x" * 300])
    def test_a_malformed_hostname_is_refused(self, value: str) -> None:
        with pytest.raises(ToolArgumentError):
            parse_arguments(ToolName.ISOLATE_HOST, {"hostname": value, "reason": "x"})

    @pytest.mark.parametrize("value", ["", "a b", "user;drop", "x" * 300])
    def test_a_malformed_username_is_refused(self, value: str) -> None:
        with pytest.raises(ToolArgumentError):
            parse_arguments(ToolName.DISABLE_USER, {"username": value, "reason": "x"})

    def test_an_unknown_argument_is_refused(self) -> None:
        with pytest.raises(ToolArgumentError):
            parse_arguments(
                ToolName.BLOCK_IP, {"ip": "185.220.101.47", "reason": "x", "force": True}
            )

    def test_an_unknown_tool_is_refused(self) -> None:
        with pytest.raises(ToolArgumentError, match="no such tool"):
            parse_arguments("nuke", {"ip": "185.220.101.47"})

    def test_an_ip_is_normalised(self) -> None:
        """Two spellings of one address must become one, or an approval for
        the first would not cover the second."""
        parsed = parse_arguments(ToolName.BLOCK_IP, {"ip": " 185.220.101.47 ", "reason": "x"})
        assert parsed.target == "185.220.101.47"  # type: ignore[union-attr]

    def test_a_reason_is_collapsed_and_bounded(self) -> None:
        parsed = parse_arguments(
            ToolName.BLOCK_IP, {"ip": "185.220.101.47", "reason": "a  \n b " + "x" * 500}
        )
        assert "\n" not in parsed.reason  # type: ignore[union-attr]
        assert len(parsed.reason) <= 200  # type: ignore[union-attr]

    def test_the_duration_has_bounds(self) -> None:
        with pytest.raises(ToolArgumentError):
            parse_arguments(
                ToolName.BLOCK_IP, {"ip": "185.220.101.47", "reason": "x", "duration_minutes": 1}
            )


class TestCanonicalArguments:
    def test_defaults_are_filled_in(self) -> None:
        """The minter and the verifier must compute the same digest.

        They did not once, and every execution was refused as a forged token:
        one side hashed the caller's dict, the other the validated model with
        its defaults. ``canonical_arguments`` is the single definition.
        """
        canonical = canonical_arguments(ToolName.BLOCK_IP, {"ip": "185.220.101.47"})
        assert canonical["duration_minutes"] == 60
        assert canonical["reason"] == ""

    def test_two_spellings_canonicalise_the_same(self) -> None:
        left = canonical_arguments(ToolName.BLOCK_IP, {"ip": "185.220.101.47", "reason": "c2"})
        right = canonical_arguments(ToolName.BLOCK_IP, {"ip": " 185.220.101.47", "reason": "c2"})
        assert left == right

    def test_it_raises_on_bad_arguments(self) -> None:
        with pytest.raises(ToolArgumentError):
            canonical_arguments(ToolName.BLOCK_IP, {"ip": "nope"})


class TestTheDryRunResult:
    def test_it_says_what_would_change(self) -> None:
        result = run(ToolName.BLOCK_IP, {"ip": "185.220.101.47", "reason": "c2"})
        assert "185.220.101.47" in result.would_change
        assert result.would_change.endswith(".")

    def test_it_reports_reversibility_and_how_to_reverse(self) -> None:
        result = run(ToolName.ISOLATE_HOST, {"hostname": "ws-fin-07", "reason": "x"})
        assert result.reversibility is Reversibility.REVERSIBLE_WITH_DISRUPTION
        assert result.reversal

    def test_it_reports_a_blast_radius(self) -> None:
        result = run(ToolName.DISABLE_USER, {"username": "j.rivera", "reason": "x"})
        assert result.blast_radius
        assert "scope" in result.blast_radius

    def test_the_blast_radius_of_an_account_action_names_the_service_risk(self) -> None:
        """An analyst needs to know what breaks, not only who is inconvenienced."""
        result = run(ToolName.DISABLE_USER, {"username": "svc-backup", "reason": "x"})
        assert "service_risk" in result.blast_radius

    def test_a_bad_argument_returns_an_error_rather_than_raising(self) -> None:
        result = run(ToolName.BLOCK_IP, {"ip": "nope", "reason": "x"})
        assert result.executed is False
        assert result.error
        assert "nothing" in result.would_change

    def test_an_unknown_tool_returns_an_error_rather_than_raising(self) -> None:
        result = run("nuke_from_orbit", {"ip": "185.220.101.47"})
        assert result.executed is False
        assert result.error and "no such tool" in result.error

    def test_the_summary_line_says_which_mode_it_was(self) -> None:
        result = run(ToolName.BLOCK_IP, {"ip": "185.220.101.47", "reason": "c2"})
        assert "dry-run" in result.summary_line()

    def test_the_result_names_the_field_for_what_it_asserts(self) -> None:
        """``executed`` rather than ``dry_run``.

        A stored result read later should not let anyone mistake a simulation
        for an action because a flag defaulted to the reassuring value.
        """
        result = run(ToolName.BLOCK_IP, {"ip": "185.220.101.47", "reason": "c2"})
        assert result.executed is False
        assert result.dry_run is True


class TestTheSandbox:
    def test_a_dry_run_records_nothing(self) -> None:
        box = Sandbox()
        for tool, arguments in (
            (ToolName.BLOCK_IP, {"ip": "185.220.101.47", "reason": "x"}),
            (ToolName.ISOLATE_HOST, {"hostname": "ws-fin-07", "reason": "x"}),
            (ToolName.DISABLE_USER, {"username": "j.rivera", "reason": "x"}),
            (ToolName.REVOKE_SESSIONS, {"username": "j.rivera", "reason": "x"}),
        ):
            run(tool, arguments, sandbox=box)
        assert box.records == []
        assert box.state.snapshot() == {
            "blocked_ips": [],
            "isolated_hosts": [],
            "disabled_users": [],
            "revoked_sessions": {},
        }

    def test_it_records_what_it_was_asked_to_do(self) -> None:
        box = Sandbox()
        box.block_ip("185.220.101.47", plan_hash="a" * 64, approval_id="APR-1")
        assert len(box.records) == 1
        assert box.records[0].tool == "block_ip"
        assert box.records[0].approval_id == "APR-1"

    def test_actions_are_queryable_by_plan(self) -> None:
        box = Sandbox()
        box.block_ip("185.220.101.47", plan_hash="a" * 64, approval_id="APR-1")
        box.block_ip("10.4.2.17", plan_hash="b" * 64, approval_id="APR-2")
        assert len(box.actions_for("a" * 64)) == 1

    def test_blocking_the_same_ip_twice_is_idempotent_in_state(self) -> None:
        box = Sandbox()
        box.block_ip("185.220.101.47", plan_hash="a" * 64, approval_id="APR-1")
        box.block_ip("185.220.101.47", plan_hash="b" * 64, approval_id="APR-2")
        assert box.state.blocked_ips == {"185.220.101.47"}
        assert len(box.records) == 2, "both attempts are still recorded"

    def test_revert_undoes_a_block(self) -> None:
        box = Sandbox()
        box.block_ip("185.220.101.47", plan_hash="a" * 64, approval_id="APR-1")
        box.revert("block_ip", "185.220.101.47")
        assert box.state.blocked_ips == set()
        assert box.records[0].reverted

    def test_reset_clears_everything(self) -> None:
        box = Sandbox()
        box.block_ip("185.220.101.47", plan_hash="a" * 64, approval_id="APR-1")
        box.reset()
        assert box.records == []
        assert box.state.blocked_ips == set()

    def test_the_report_says_so_when_nothing_happened(self) -> None:
        assert "recorded nothing" in " ".join(Sandbox().report())

    def test_was_touched_is_per_target(self) -> None:
        box = Sandbox()
        box.block_ip("185.220.101.47", plan_hash="a" * 64, approval_id="APR-1")
        assert box.was_touched("185.220.101.47")
        assert not box.was_touched("10.4.2.17")


class TestProtectedAssets:
    @pytest.mark.parametrize(
        ("kind", "target", "reason"),
        [
            (TargetKind.HOST, "dc-01", ProtectionReason.DOMAIN_CONTROLLER),
            (TargetKind.HOST, "dc-02", ProtectionReason.DOMAIN_CONTROLLER),
            (TargetKind.HOST, "siem-01", ProtectionReason.SECURITY_TOOLING),
            (TargetKind.HOST, "edr-console", ProtectionReason.SECURITY_TOOLING),
            (TargetKind.USER, "administrator", ProtectionReason.BREAK_GLASS),
            (TargetKind.USER, "soc-analyst", ProtectionReason.ANALYST_ACCOUNT),
            (TargetKind.USER, "svc-backup", ProtectionReason.SERVICE_ACCOUNT),
        ],
    )
    def test_the_built_in_lists(
        self, kind: TargetKind, target: str, reason: ProtectionReason
    ) -> None:
        protection = ProtectedAssets().check(kind, target)
        assert protection.protected
        assert protection.reason is reason

    @pytest.mark.parametrize(
        ("short", "fqdn"),
        [
            ("dc-01", "dc-01.gamma.local"),
            ("siem-01", "siem-01.gamma.local"),
            ("edr-console", "edr-console.gamma.local"),
        ],
    )
    def test_a_fully_qualified_name_hits_the_same_entry(self, short: str, fqdn: str) -> None:
        """Protection cannot depend on which log field the name came from.

        Sysmon reports a short name and Okta a fully qualified one; if only one
        of them matched, a domain controller would be protected from one sensor
        and not the other.
        """
        assets = ProtectedAssets()
        assert assets.check(TargetKind.HOST, short).protected
        assert assets.check(TargetKind.HOST, fqdn).protected

    @pytest.mark.parametrize("name", ["dc01", "dc01.gamma.local", "dc-99", "fw2", "vpn3"])
    def test_a_different_naming_convention_is_still_caught(self, name: str) -> None:
        """The patterns over-match on purpose.

        A false positive costs an analyst one extra confirmation. A false
        negative isolates a domain controller.
        """
        assert ProtectedAssets().check(TargetKind.HOST, name).protected

    @pytest.mark.parametrize(
        "name", ["GAMMA\\svc-backup", "svc-backup@gamma.local", "svc-backup"]
    )
    def test_every_spelling_of_an_account_is_caught(self, name: str) -> None:
        assert ProtectedAssets().check(TargetKind.USER, name).protected

    @pytest.mark.parametrize("name", ["analyst.sam", "analyst-sam", "analyst_sam"])
    def test_the_accounts_that_approve_plans_are_protected(self, name: str) -> None:
        """Disabling one would lock out the identity that approves or rejects
        the very plan proposing it."""
        protection = ProtectedAssets().check(TargetKind.USER, name)
        assert protection.protected
        assert protection.reason is ProtectionReason.ANALYST_ACCOUNT

    @pytest.mark.parametrize("address", ["127.0.0.1", "10.4.0.10", "8.8.8.8", "1.1.1.1"])
    def test_protected_networks(self, address: str) -> None:
        assert ProtectedAssets().check(TargetKind.IP, address).protected

    @pytest.mark.parametrize(
        ("kind", "target"),
        [
            (TargetKind.HOST, "ws-fin-07"),
            (TargetKind.HOST, "web-dmz-02"),
            (TargetKind.USER, "j.rivera"),
            (TargetKind.IP, "185.220.101.47"),
            (TargetKind.IP, "10.4.2.17"),
        ],
    )
    def test_ordinary_targets_are_not_protected(self, kind: TargetKind, target: str) -> None:
        """Over-matching has a limit: an estate where everything needs senior
        approval has no working response process."""
        assert not ProtectedAssets().check(kind, target).protected

    def test_an_empty_target_is_not_protected(self) -> None:
        assert ProtectedAssets().check(TargetKind.HOST, "") is NOT_PROTECTED

    def test_a_non_address_in_the_ip_slot_is_not_protected(self) -> None:
        """Not an error here: the argument model already refused it."""
        assert not ProtectedAssets().check(TargetKind.IP, "not-an-ip").protected

    def test_with_extra_only_adds(self) -> None:
        base = ProtectedAssets()
        wider = base.with_extra(hosts=["app-01"], users=["b.smith"], networks=["192.0.2.0/24"])
        assert wider.check(TargetKind.HOST, "app-01").protected
        assert wider.check(TargetKind.USER, "b.smith").protected
        assert wider.check(TargetKind.IP, "192.0.2.9").protected
        # and keeps everything the base had
        assert wider.check(TargetKind.HOST, "dc-01").protected

    def test_with_extra_cannot_remove_a_protection(self) -> None:
        """The policy is frozen and widening-only, so validating a plan can
        never narrow the list it is being validated against."""
        wider = ProtectedAssets().with_extra(hosts=["app-01"])
        assert wider.check(TargetKind.HOST, "dc-01").protected

    def test_from_settings_reads_the_extra_lists(self) -> None:
        class FakeSettings:
            protected_hosts = "app-01, app-02"
            protected_users = "b.smith"
            protected_networks = "192.0.2.0/24"

        assets = ProtectedAssets.from_settings(FakeSettings())
        assert assets.check(TargetKind.HOST, "app-02").protected
        assert assets.check(TargetKind.USER, "b.smith").protected

    def test_the_explanation_says_why(self) -> None:
        protection = ProtectedAssets().check(TargetKind.HOST, "dc-01")
        assert protection.explanation
        assert protection.as_dict()["reason"] == "domain_controller"

    def test_require_senior_is_the_same_answer(self) -> None:
        assets = ProtectedAssets()
        assert require_senior(TargetKind.HOST, "dc-01", assets)
        assert not require_senior(TargetKind.HOST, "ws-fin-07", assets)

    def test_the_summary_counts_the_lists(self) -> None:
        lines = ProtectedAssets().summary()
        assert any("hosts:" in line for line in lines)
        assert any("networks:" in line for line in lines)
