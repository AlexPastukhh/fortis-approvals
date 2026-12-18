#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
PYTHON="${PYTHON:-python3}"

# Public-repository ubuntu-latest provides four vCPUs.
# Retain the original one-worker local mode and the exact pinned workflow.
if [[ "${GITHUB_ACTIONS:-}" == true ]]; then
  default_jobs=4
else
  default_jobs=1
fi
jobs="${OFFLINE_TEST_JOBS:-$default_jobs}"

tests=(
  test_offline_suite_runner.py
  test_core.py
  test_gateway.py
  test_owner_portal.py
  test_owner_portal_input.py
  test_owner_incident_ux.py
  test_orphaned_worker_claim_release.py
  test_visual_media_release.py
  test_owner_incident_portal.py
  test_machine_uncertain_inventory.py
  test_worker_observability.py
  test_owner_shell_portal.py
  test_owner_inventory.py
  test_owner_policy_preview.py
  test_owner_policy_draft_ledger.py
  test_owner_policy_change_challenge.py
  test_owner_policy_review_http.py
  test_owner_policy_review_http_crypto.py
  test_owner_policy_authority_phase6.py
  test_owner_policy_active_store_phase6b.py
  test_owner_policy_audit_witness_phase6b2.py
  test_owner_policy_monotonic_fence_phase6b3.py
  test_owner_policy_recovery_evidence_phase6b4.py
  test_owner_policy_local_core_phase6c.py
  test_owner_policy_engine_v2.py
  test_owner_read_ask_v3.py
  test_owner_all_method_sonar_v3.py
  test_owner_label_allow_guard.py
  test_owner_policy_local_deny_apply_phase6c1.py
  test_owner_policy_local_deny_apply_crypto.py
  test_owner_policy_local_deny_http_phase6c2.py
  test_owner_policy_local_deny_http_crypto.py
  test_owner_policy_local_bundle_phase6c3.py
  test_owner_policy_r7_optin_phase6c4.py
  test_owner_policy_legacy_fence_phase6c5.py
  test_owner_policy_actor_scoped_deny_phase6c6.py
  test_owner_policy_cross_process_phase6c7.py
  test_owner_policy_worker_census_phase6c8.py
  test_powershell_machine_gateway.py
  test_powershell_owner_mount.py
  test_machine_powershell_gateway_mount_release.py
  test_powershell_machine_client.py
  test_owner_shell_release.py
  test_owner_shell_release_source.py
  test_owner_release_handoff.py
  test_powershell_executor_extraction.py
  test_powershell_machine_contract.py
  test_runtime.py
  test_repo_action_contract.py
  test_repo_ingress.py
  test_repo_sonar_read_contract.py
  test_repo_sonar_read_ingress.py
  test_repo_sonar_tools.py
  test_sonar.py
  test_sonar_inventory.py
  test_sonar_preflight.py
  test_sonar_probe.py
  test_sonar_read_adapter.py
  test_sonar_review_scenario.py
  test_r6_repo_sonar_read_to_approvals_tls_offline.py
  test_r7_unified_candidate.py
  test_github_pilot.py
  test_github_pilot_package.py
  test_action_core_network_guard.py
  test_action_core_network_release_source.py
  test_github_file_pr.py
  test_github_ci_read.py
  test_github_cd_queue_read.py
  test_visual_review.py
  test_visual_revisions.py
  test_native_workflow.py
  test_native_bootstrap_main.py
  test_native_git_push_diagnostics.py
  test_git_transfer_efficiency.py
  test_native_pending_status.py
  test_native_worker_exception.py
  test_native_claim_single_delivery.py
  test_dynamic_github_repos.py
  test_native_github_ci.py
  test_dynamic_github_release_source.py
  test_p4_cd_owner_release.py
  test_release_bounded_record_source.py
  test_release_checked_image_source.py
  test_release_auto_owner.py
  test_release_validation_runner.py
  test_release_emergency_image_source.py
  test_release_emergency_source_mount_preflight.py
  test_release_emergency_promote_source.py
  test_analysis_review.py
  test_extensions.py
  test_declarative_read.py
  test_openapi_intake.py
  test_source_generator.py
  test_source_workspace.py
  test_source_onboarding.py
  test_source_strategy.py
  test_mirror_signing.py
  test_extensions_http.py
  test_extensions_tooling.py
  test_own_api_onboarding.py
  test_own_api_tools.py
  test_own_api_read_v2_manifest.py
  test_own_api_read_v2_acceptance.py
  test_provider_credentials.py
  test_extensions_tls.py
  test_r7_runtime_endpoints.py
  test_review_state_restore.py
  test_review_runtime_contract.py
  test_smoke_tmpfs.py
  test_smoke_locked_backup.py
  test_review_repo_get.py
  test_modularized_candidate_manifest.py
  # PR1 diagnostics are part of mandatory source CI, not optional ad-hoc tests.
  test_pr1_git_push_audit_phase.py
  test_pr1b_github_read_errors.py
  test_pr1c_github_http_signals.py
  test_pr1d_create_pr_phases_precore.py
  test_pr1e_diagnostic_contract.py
  test_pr1f_closure.py
  test_pr1g_artifact_validation_phase.py
  test_pr1h_final_contract.py
  test_pr2_incident_inspector.py
  test_pr3_git_delivery.py
  test_automatic_read_retries.py
  test_command_intents.py
  test_intent_result_recovery.py
  test_release_label_recovery.py
  test_intent_target_efficiency.py
  test_delivery_intents.py
  test_intent_cli.py
  test_workspace_intents.py
  test_intent_native_integration.py
  test_release_storage_source.py
  test_release_uncertain_growth.py
  test_registry_boundary.py
  test_registry_gateway_read.py
  test_registry_gateway_unix_candidate.py
  test_registry_extension_provider_fit.py
  test_registry_owner_policy_crypto.py
  test_r7_registry_reader_mount.py
  test_registry_owner_pinned_pidfd.py
  test_registry_release_mount_admission.py
  test_registry_owner_candidate_pidfd_observation.py
  test_registry_state_journal.py
  test_registry_state_journal_v2.py
  test_registry_functional_v1_journal.py
  test_registry_owner_functional_v1_bootstrap.py
  test_registry_owner_windows_launcher_source.py
  test_registry_owner_volume_contract_source.py
  test_registry_owner_volume_windows_readonly_source.py
  test_registry_owner_volume_root_helpers.py
  test_registry_owner_pilot_bootstrap.py
  test_registry_source_composition.py
  test_registry_functional_review_runtime.py
  test_registry_original_two_merges.py
  test_registry_local_candidate_read_service.py
  test_registry_functional_v1_cross_uid_probe.py
  test_registry_functional_v1_backup.py
  test_registry_recovery_snapshot.py
  test_registry_checkpoint_cas.py
  test_registry_recovery_reconcile.py
  test_registry_owner_peer_boundary.py
  test_registry_owner_read_boundary.py
  test_registry_checkpoint_read_transport.py
  test_registry_checkpoint_read_responder.py
  test_registry_owner_runtime_isolation.py
  test_registry_owner_storage_denial.py
  test_registry_enrollment_cutover.py
  # Registry Functional V1 successor (source-only; no live grants).
  test_composite_authority.py
  test_composite_executor.py
  test_composite_journal.py
  test_composite_preservation.py
  test_composite_successor.py
  test_maintenance_boundaries.py
  test_maintenance_gate.py
  test_maintenance_http.py
  test_merge_register.py
  test_merge_source_transport.py
  test_native_merge_discovery.py
  test_registry_group_binding.py
  test_registry_release_domain.py
  test_registry_release_event_journal.py
  test_registry_release_planner.py
  test_registry_semantic_contract.py
  test_registry_source_lineage.py
  test_bootstrap_delivery_history.py
  test_four_edge_history_component.py
  test_registry_transition_contract.py
  test_semantic_access.py
  test_semantic_enrollment.py
  test_semantic_wire.py
  test_successor_evidence.py
  test_transition_authority.py
)
"$PYTHON" -B scripts/run-offline-suites.py --python "$PYTHON" --jobs "$jobs" "${tests[@]}"

# Mandatory isolated browser-logic tests; missing Node fails CI.
echo '=== local_deny_ui.test.cjs + ui.test.cjs ==='
node --test fortis_approvals/tests/local_deny_ui.test.cjs fortis_approvals/tests/ui.test.cjs

# Keep the normal offline suite on GitHub's merge tree. The release runner
# independently selects the exact event source and fails this same job.
if [[ "${GITHUB_ACTIONS:-}" == true ]]; then
  "$PYTHON" -B scripts/release-validation.py --output "${RUNNER_TEMP:?runner temp required}/fortis-release-validation-${GITHUB_RUN_ID:?run id required}-${GITHUB_RUN_ATTEMPT:?attempt required}"
fi
