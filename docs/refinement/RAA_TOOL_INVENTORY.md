# RAA v4.0.1 — Complete Existing Tool Inventory (387 MCP Tools)

Generated directly from `build_registry()` (`src/raa/tools/`).

| # | Tool | Family | Profiles | Scopes | Module | Handler | Read-Only | Idempotent |
| :---: | :--- | :--- | :--- | :--- | :--- | :--- | :---: | :---: |
| 1 | `action_approval_decide` | `safety` | api, core, dynamic, full, swarm, ui | — | `session_control.py` | `_action_approval_decide` | No | Yes |
| 2 | `action_approval_request` | `safety` | api, core, dynamic, full, swarm, ui | — | `session_control.py` | `_action_approval_request` | No | Yes |
| 3 | `admin_audit_query` | `admin` | admin, full | — | `admin.py` | `_admin_audit_query` | Yes | Yes |
| 4 | `admin_audit_verify` | `admin` | admin, api, core, dynamic, full, swarm, ui | — | `admin.py` | `_admin_audit_verify` | Yes | Yes |
| 5 | `admin_backup_create` | `admin` | admin, full | project.read | `admin.py` | `_admin_backup_create` | Yes | Yes |
| 6 | `admin_backup_restore` | `admin` | admin, full | — | `admin.py` | `_admin_backup_restore` | No | Yes |
| 7 | `admin_doctor` | `admin` | admin, api, core, dynamic, full, swarm, ui | — | `admin.py` | `_admin_doctor` | Yes | Yes |
| 8 | `admin_engine_list` | `admin` | admin, full | — | `admin.py` | `_admin_engine_list` | Yes | Yes |
| 9 | `admin_engine_verify` | `admin` | admin, full | — | `admin.py` | `_admin_engine_verify` | Yes | Yes |
| 10 | `admin_license_report` | `admin` | admin, full | — | `admin.py` | `_admin_license_report` | Yes | Yes |
| 11 | `admin_policy_get` | `admin` | admin, api, core, dynamic, full, swarm, ui | — | `platform.py` | `_admin_policy_get` | Yes | Yes |
| 12 | `admin_retention_purge` | `admin` | admin, full | — | `admin.py` | `_admin_retention_purge` | No | Yes |
| 13 | `admin_sbom_generate` | `admin` | admin, api, core, dynamic, full, swarm, ui | — | `admin.py` | `_admin_sbom_generate` | Yes | Yes |
| 14 | `admin_signature_verify` | `admin` | admin, full | — | `admin.py` | `_admin_signature_verify` | Yes | Yes |
| 15 | `admin_system_metrics` | `admin` | admin, api, core, dynamic, full, swarm, ui | — | `admin.py` | `_admin_system_metrics` | Yes | Yes |
| 16 | `admin_ztna_tunnel_config` | `admin` | admin, full | — | `admin.py` | `_admin_ztna_tunnel_config` | Yes | Yes |
| 17 | `agent_coverage_get` | `admin` | admin, api, core, dynamic, full, swarm, ui | project.read | `admin.py` | `_agent_coverage_get` | Yes | Yes |
| 18 | `ai_appfunction_discover` | `analysis` | api, core, dynamic, full, swarm, ui | project.read, static.read | `analysis.py` | `_ai_appfunction_discover` | Yes | Yes |
| 19 | `ai_model_inspect` | `analysis` | api, core, dynamic, full, swarm, ui | project.read, static.read | `analysis.py` | `_ai_model_inspect` | Yes | Yes |
| 20 | `ai_prompt_extract` | `analysis` | api, core, dynamic, full, swarm, ui | project.read, static.read | `analysis.py` | `_ai_prompt_extract` | Yes | Yes |
| 21 | `airgap_lastbook_query` | `knowledge` | api, core, dynamic, full, swarm, ui | — | `advanced_binary.py` | `_airgap_lastbook_query` | Yes | Yes |
| 22 | `analysis_cancel` | `analysis` | api, core, dynamic, full, swarm, ui | project.read | `analysis.py` | `_analysis_cancel` | No | No |
| 23 | `analysis_get_report` | `analysis` | api, core, dynamic, full, minimal, ui | project.read | `analysis.py` | `_analysis_get_report` | Yes | Yes |
| 24 | `analysis_get_status` | `analysis` | api, core, dynamic, full, minimal, ui | project.read | `analysis.py` | `_analysis_get_status` | Yes | Yes |
| 25 | `analysis_start` | `analysis` | api, core, dynamic, full, minimal, ui | project.read, static.read | `analysis.py` | `_analysis_start` | No | No |
| 26 | `android_debloat_apply` | `wireless_tv` | api, core, dynamic, full, swarm, ui | — | `wireless_tv.py` | `_android_debloat_apply` | No | No |
| 27 | `android_debloat_inspect` | `wireless_tv` | api, core, dynamic, full, swarm, ui | — | `wireless_tv.py` | `_android_debloat_inspect` | Yes | Yes |
| 28 | `android_get_certificate_info` | `analysis` | api, core, dynamic, full, swarm, ui | project.read, static.read | `analysis.py` | `_android_get_certificate_info` | Yes | Yes |
| 29 | `android_get_exported_surface` | `analysis` | api, core, dynamic, full, swarm, ui | project.read, static.read | `analysis.py` | `_android_get_exported_surface` | Yes | Yes |
| 30 | `android_get_manifest` | `analysis` | api, core, dynamic, full, minimal, ui | project.read, static.read | `analysis.py` | `_android_get_manifest` | Yes | Yes |
| 31 | `android_get_network_config` | `analysis` | api, core, dynamic, full, swarm, ui | project.read, static.read | `analysis.py` | `_android_get_network_config` | Yes | Yes |
| 32 | `android_get_resource` | `analysis` | api, core, dynamic, full, swarm, ui | project.read, static.read | `analysis.py` | `_android_get_resource` | Yes | Yes |
| 33 | `android_list_components` | `analysis` | api, core, dynamic, full, swarm, ui | project.read, static.read | `analysis.py` | `_android_list_components` | Yes | Yes |
| 34 | `android_list_dex` | `analysis` | api, core, dynamic, full, swarm, ui | project.read, static.read | `analysis.py` | `_android_list_dex` | Yes | Yes |
| 35 | `android_list_native_libraries` | `analysis` | api, core, dynamic, full, swarm, ui | project.read, static.read | `analysis.py` | `_android_list_native_libraries` | Yes | Yes |
| 36 | `android_list_permissions` | `analysis` | api, core, dynamic, full, swarm, ui | project.read, static.read | `analysis.py` | `_android_list_permissions` | Yes | Yes |
| 37 | `android_list_resources` | `analysis` | api, core, dynamic, full, swarm, ui | project.read, static.read | `analysis.py` | `_android_list_resources` | Yes | Yes |
| 38 | `api_backend_recon` | `api` | api, full | network.crawl | `api.py` | `_api_backend_recon` | Yes | Yes |
| 39 | `api_bypass_403_test` | `api` | api, full | — | `api.py` | `_api_bypass_403_test` | Yes | Yes |
| 40 | `api_capture_start` | `api` | api, full | network.capture, project.read | `api.py` | `_api_capture_start` | No | No |
| 41 | `api_capture_status` | `api` | api, full | project.read | `api.py` | `_api_capture_status` | Yes | Yes |
| 42 | `api_capture_stop` | `api` | api, full | project.read | `api.py` | `_api_capture_stop` | No | No |
| 43 | `api_cluster_operations` | `api` | api, full | project.read | `api.py` | `_api_cluster_operations` | No | No |
| 44 | `api_collection_run` | `api` | api, full | network.crawl | `api.py` | `_api_collection_run` | Yes | No |
| 45 | `api_diff_contracts` | `api` | api, full | project.read | `api.py` | `_api_diff_contracts` | Yes | Yes |
| 46 | `api_export_har` | `api` | api, full | export.write, project.read | `api.py` | `_api_export_har` | Yes | Yes |
| 47 | `api_export_hoppscotch` | `api` | api, full | export.write, project.read | `api.py` | `_api_export_hoppscotch` | No | Yes |
| 48 | `api_export_postman` | `api` | api, full | export.write, project.read | `api.py` | `_api_export_postman` | Yes | Yes |
| 49 | `api_generate_client` | `api` | api, full | export.raw, project.read | `api.py` | `_api_generate_client` | No | No |
| 50 | `api_generate_spec` | `api` | api, full | project.read | `api.py` | `_api_generate_spec` | No | No |
| 51 | `api_get_drift` | `api` | api, full | project.read | `api.py` | `_api_get_drift` | Yes | Yes |
| 52 | `api_get_flow` | `api` | api, full | project.read | `api.py` | `_api_get_flow` | Yes | Yes |
| 53 | `api_get_operation` | `api` | api, full | project.read | `api.py` | `_api_get_operation` | Yes | Yes |
| 54 | `api_har_ingest_synthesize` | `api` | api, full | project.read, static.read | `core_intel.py` | `_api_har_ingest_synthesize` | No | Yes |
| 55 | `api_http_replay_fuzz` | `api` | api, full | network.osint | `core_intel.py` | `_api_http_replay_fuzz` | No | No |
| 56 | `api_infer_schemas` | `api` | api, full | project.read | `api.py` | `_api_infer_schemas` | No | No |
| 57 | `api_list_flows` | `api` | api, full | project.read | `api.py` | `_api_list_flows` | Yes | Yes |
| 58 | `api_list_operations` | `api` | api, full | project.read | `api.py` | `_api_list_operations` | Yes | Yes |
| 59 | `api_rotating_proxy_session` | `api` | api, full | — | `api.py` | `_api_rotating_proxy_session` | Yes | Yes |
| 60 | `api_run_contract_tests` | `api` | api, full | network.capture, project.read | `api.py` | `_api_run_contract_tests` | No | No |
| 61 | `api_semantic_waf_audit` | `api` | api, full | — | `api.py` | `_api_semantic_waf_audit` | Yes | Yes |
| 62 | `api_synthesize_spec` | `api` | api, full | project.read | `api.py` | `_api_synthesize_spec` | No | No |
| 63 | `apk_fetch_upstream` | `artifacts` | api, core, dynamic, full, swarm, ui | network.fetch | `artifacts.py` | `_apk_fetch_upstream` | No | No |
| 64 | `apk_patch` | `rebuild` | api, core, dynamic, full, swarm, ui | android.patch, project.read | `rebuild.py` | `_apk_patch` | No | No |
| 65 | `apk_sign` | `rebuild` | api, core, dynamic, full, swarm, ui | android.sign, project.read | `rebuild.py` | `_apk_sign` | No | No |
| 66 | `apkeep_download_app` | `artifacts` | api, core, dynamic, full, swarm, ui | project.write, static.read | `artifacts.py` | `_apkeep_download_app` | No | No |
| 67 | `app_install` | `dynamic` | dynamic, full | android.install | `dynamic.py` | `_app_install` | No | No |
| 68 | `app_launch` | `dynamic` | dynamic, full | dynamic.device | `dynamic.py` | `_app_launch` | No | No |
| 69 | `app_stop` | `dynamic` | dynamic, full | dynamic.device | `dynamic.py` | `_app_stop` | No | No |
| 70 | `artifact_compare` | `diff` | api, core, dynamic, full, swarm, ui | project.read, static.read | `diff.py` | `_artifact_compare` | Yes | Yes |
| 71 | `artifact_get_info` | `artifacts` | api, core, dynamic, full, minimal, ui | project.read | `artifacts.py` | `_artifact_get_info` | Yes | Yes |
| 72 | `artifact_ingest` | `artifacts` | api, core, dynamic, full, minimal, ui | project.write, static.read | `artifacts.py` | `_artifact_ingest` | No | No |
| 73 | `artifact_list` | `artifacts` | api, core, dynamic, full, swarm, ui | project.read | `artifacts.py` | `_artifact_list` | Yes | Yes |
| 74 | `artifact_list_files` | `artifacts` | api, core, dynamic, full, swarm, ui | project.read, static.read | `artifacts.py` | `_artifact_list_files` | Yes | Yes |
| 75 | `assets_palette_typography_extract` | `ui` | api, core, dynamic, full, swarm, ui | — | `ui_reconstruction.py` | `_assets_palette_typography_extract` | Yes | Yes |
| 76 | `audit_elephant_draft_spec` | `cognitive` | api, core, dynamic, full, swarm, ui | project.read, project.write | `cognitive.py` | `_audit_elephant_draft_spec` | No | Yes |
| 77 | `audit_goldfish_adversarial_review` | `cognitive` | api, core, dynamic, full, swarm, ui | project.read | `cognitive.py` | `_audit_goldfish_adversarial_review` | Yes | Yes |
| 78 | `binary_byte_search_entropy` | `binary` | api, core, dynamic, full, swarm, ui | — | `enterprise.py` | `_binary_byte_search_entropy` | Yes | Yes |
| 79 | `browser_handoff_trigger` | `vault_shield` | api, core, dynamic, full, swarm, ui | — | `vault_shield.py` | `_browser_handoff_trigger` | No | No |
| 80 | `capa_scan` | `security` | api, core, dynamic, full, swarm, ui | project.read, static.read | `security.py` | `_capa_scan` | Yes | Yes |
| 81 | `capabilities_get` | `platform` | api, core, dynamic, full, minimal, ui | — | `platform.py` | `_capabilities` | Yes | Yes |
| 82 | `channel_apk_deliver` | `channels` | api, core, dynamic, full, swarm, ui | — | `channels.py` | `_channel_apk_deliver` | No | No |
| 83 | `channel_file_deliver` | `channels` | api, core, dynamic, full, swarm, ui | — | `channels.py` | `_channel_file_deliver` | No | No |
| 84 | `channel_intensity_configure` | `channels` | api, core, dynamic, full, swarm, ui | — | `channels.py` | `_channel_intensity_configure` | No | Yes |
| 85 | `channel_intensity_get` | `channels` | api, core, dynamic, full, swarm, ui | — | `channels.py` | `_channel_intensity_get` | Yes | Yes |
| 86 | `channel_message_dispatch` | `channels` | api, core, dynamic, full, swarm, ui | — | `channels.py` | `_channel_message_dispatch` | No | No |
| 87 | `channel_pair_whatsapp` | `channels` | api, core, dynamic, full, swarm, ui | — | `channels.py` | `_channel_pair_whatsapp` | No | No |
| 88 | `channel_progress_report` | `channels` | api, core, dynamic, full, swarm, ui | — | `channels.py` | `_channel_progress_report` | No | No |
| 89 | `channel_prompt_receive` | `channels` | api, core, dynamic, full, swarm, ui | — | `channels.py` | `_channel_prompt_receive` | No | No |
| 90 | `channel_test_ping` | `channels` | api, core, dynamic, full, swarm, ui | — | `channels.py` | `_channel_test_ping` | No | No |
| 91 | `channel_whitelist_manage` | `channels` | api, core, dynamic, full, swarm, ui | — | `channels.py` | `_channel_whitelist_manage` | No | No |
| 92 | `clean_room_spec_extract` | `ui` | api, core, dynamic, full, swarm, ui | — | `ui_reconstruction.py` | `_clean_room_spec_extract` | Yes | Yes |
| 93 | `cli_harness_dispatch` | `harness` | api, core, dynamic, full, swarm, ui | — | `enterprise.py` | `_cli_harness_dispatch` | No | Yes |
| 94 | `copilot_suggest_next` | `security` | api, core, dynamic, full, swarm, ui | — | `security.py` | `_copilot_suggest_next` | Yes | Yes |
| 95 | `crawl_endpoint_docs` | `api` | api, full | — | `api.py` | `_crawl_endpoint_docs` | Yes | Yes |
| 96 | `crawl_privacy_policy_audit` | `api` | api, full | — | `api.py` | `_crawl_privacy_policy_audit` | Yes | Yes |
| 97 | `db_sqlite_forensic_extract` | `forensics` | api, core, dynamic, full, swarm, ui | — | `ui_reconstruction.py` | `_db_sqlite_forensic_extract` | Yes | Yes |
| 98 | `dedex_agent_scan` | `source` | api, core, dynamic, full, swarm, ui | project.read, static.read | `dedex.py` | `_dedex_agent_scan` | Yes | Yes |
| 99 | `dedex_analyze_billing` | `source` | api, core, dynamic, full, swarm, ui | project.read, static.read | `dedex.py` | `_dedex_analyze_billing` | Yes | Yes |
| 100 | `dedex_decode_arsc` | `source` | api, core, dynamic, full, swarm, ui | project.read, static.read | `dedex.py` | `_dedex_decode_arsc` | Yes | Yes |
| 101 | `dedex_decompile_class` | `source` | api, core, dynamic, full, swarm, ui | project.read, static.read | `dedex.py` | `_dedex_decompile_class` | Yes | Yes |
| 102 | `dedex_decompile_method` | `source` | api, core, dynamic, full, swarm, ui | project.read, static.read | `dedex.py` | `_dedex_decompile_method` | Yes | Yes |
| 103 | `dedex_decompile_native` | `source` | api, core, dynamic, full, swarm, ui | project.read, static.read | `dedex.py` | `_dedex_decompile_native` | Yes | Yes |
| 104 | `dedex_emulate_decrypt` | `source` | api, core, dynamic, full, swarm, ui | project.read, static.read | `dedex.py` | `_dedex_emulate_decrypt` | Yes | Yes |
| 105 | `dedex_export_project` | `source` | api, core, dynamic, full, swarm, ui | export.write, project.read, static.read | `dedex.py` | `_dedex_export_project` | No | No |
| 106 | `dedex_find_xrefs` | `source` | api, core, dynamic, full, swarm, ui | project.read, static.read | `dedex.py` | `_dedex_find_xrefs` | Yes | Yes |
| 107 | `dedex_inspect_hybrid` | `source` | api, core, dynamic, full, swarm, ui | project.read, static.read | `dedex.py` | `_dedex_inspect_hybrid` | Yes | Yes |
| 108 | `dedex_inspect_package` | `source` | api, core, dynamic, full, swarm, ui | project.read, static.read | `dedex.py` | `_dedex_inspect_package` | Yes | Yes |
| 109 | `dedex_jni_xrefs` | `source` | api, core, dynamic, full, swarm, ui | project.read, static.read | `dedex.py` | `_dedex_jni_xrefs` | Yes | Yes |
| 110 | `dedex_learn_rules` | `source` | api, core, dynamic, full, swarm, ui | — | `dedex.py` | `_dedex_learn_rules` | Yes | Yes |
| 111 | `dedex_search_classes` | `source` | api, core, dynamic, full, swarm, ui | project.read, static.read | `dedex.py` | `_dedex_search_classes` | Yes | Yes |
| 112 | `dedex_status` | `source` | api, core, dynamic, full, swarm, ui | — | `dedex.py` | `_dedex_status` | Yes | Yes |
| 113 | `dedex_verify_method` | `source` | api, core, dynamic, full, swarm, ui | project.read, static.read | `dedex.py` | `_dedex_verify_method` | Yes | Yes |
| 114 | `deobfuscate` | `unpacking` | api, core, dynamic, full, swarm, ui | export.write, project.read, static.read | `unpacking.py` | `_deobfuscate` | No | No |
| 115 | `device_app_backup_splits` | `device` | dynamic, full | — | `device_ops.py` | `_device_app_backup_splits` | No | Yes |
| 116 | `device_app_state_control` | `device` | dynamic, full | — | `device_ops.py` | `_device_app_state_control` | No | Yes |
| 117 | `device_install` | `rebuild` | api, core, dynamic, full, swarm, ui | android.install, dynamic.device, project.read | `rebuild.py` | `_device_install` | No | No |
| 118 | `device_lease` | `dynamic` | dynamic, full | dynamic.device | `dynamic.py` | `_device_lease` | No | No |
| 119 | `device_list` | `dynamic` | dynamic, full | — | `dynamic.py` | `_device_list` | Yes | Yes |
| 120 | `device_release` | `dynamic` | dynamic, full | dynamic.device | `dynamic.py` | `_device_release` | No | No |
| 121 | `device_runtime_compat_check` | `device` | api, core, dynamic, full, swarm, ui | project.read, static.read | `device_ops.py` | `_device_runtime_compat_check` | Yes | Yes |
| 122 | `device_settings_manage` | `device` | dynamic, full | — | `device_ops.py` | `_device_settings_manage` | No | Yes |
| 123 | `device_snapshot` | `dynamic` | dynamic, full | dynamic.device | `dynamic.py` | `_device_snapshot` | No | No |
| 124 | `diff_export` | `diff` | api, core, dynamic, full, swarm, ui | export.write, project.read, static.read | `diff.py` | `_diff_export` | No | No |
| 125 | `diff_get` | `diff` | api, core, dynamic, full, swarm, ui | project.read, static.read | `diff.py` | `_diff_get` | Yes | Yes |
| 126 | `diff_list_changes` | `diff` | api, core, dynamic, full, swarm, ui | project.read, static.read | `diff.py` | `_diff_list_changes` | Yes | Yes |
| 127 | `dotnet_get_type` | `framework` | api, core, dynamic, full, swarm, ui | project.read, static.read | `frameworks.py` | `_dotnet_get_type` | Yes | Yes |
| 128 | `dotnet_list_assemblies` | `framework` | api, core, dynamic, full, swarm, ui | project.read, static.read | `frameworks.py` | `_dotnet_list_assemblies` | Yes | Yes |
| 129 | `dump_dex` | `dynamic` | dynamic, full | dynamic.instrument | `dynamic.py` | `_dump_dex` | No | No |
| 130 | `dump_heap` | `dynamic` | dynamic, full | dynamic.instrument | `dynamic.py` | `_dump_heap` | No | No |
| 131 | `dump_native` | `dynamic` | dynamic, full | dynamic.instrument | `dynamic.py` | `_dump_native` | No | No |
| 132 | `dyn_adb_fleet_discover` | `dynamic` | dynamic, full | — | `dynamic.py` | `_dyn_adb_fleet_discover` | Yes | Yes |
| 133 | `dyn_agent_device_control` | `dynamic` | dynamic, full | — | `dynamic.py` | `_dyn_agent_device_control` | No | No |
| 134 | `dyn_appfunction_invoke` | `dynamic` | dynamic, full | — | `dynamic.py` | `_dyn_appfunction_invoke` | No | No |
| 135 | `dyn_burp_mcp_bridge` | `dynamic` | api, dynamic, full | — | `dynamic.py` | `_dyn_burp_mcp_bridge` | No | No |
| 136 | `dyn_device_env_mutate` | `dynamic` | dynamic, full | — | `dynamic.py` | `_dyn_device_env_mutate` | No | No |
| 137 | `dyn_docker_android_spawn` | `dynamic` | dynamic, full | — | `dynamic.py` | `_dyn_docker_android_spawn` | No | No |
| 138 | `dyn_docker_android_teardown` | `dynamic` | dynamic, full | — | `dynamic.py` | `_dyn_docker_android_teardown` | No | No |
| 139 | `dyn_emulator_arm_translation_inject` | `dynamic` | dynamic, full | — | `dynamic.py` | `_dyn_emulator_arm_translation_inject` | No | No |
| 140 | `dyn_gui_agent_crawl` | `dynamic` | dynamic, full, ui | — | `dynamic.py` | `_dyn_gui_agent_crawl` | No | No |
| 141 | `dyn_gui_record_playback` | `dynamic` | dynamic, full | — | `dynamic.py` | `_dyn_gui_record_playback` | No | No |
| 142 | `dyn_gui_state_verify` | `dynamic` | dynamic, full, ui | — | `dynamic.py` | `_dyn_gui_state_verify` | Yes | Yes |
| 143 | `dyn_httptoolkit_vpn_intercept` | `dynamic` | dynamic, full | — | `dynamic.py` | `_dyn_httptoolkit_vpn_intercept` | No | No |
| 144 | `dyn_lamda_daemon_connect` | `dynamic` | dynamic, full | — | `dynamic.py` | `_dyn_lamda_daemon_connect` | Yes | Yes |
| 145 | `dyn_lamda_touch_event` | `dynamic` | dynamic, full | — | `dynamic.py` | `_dyn_lamda_touch_event` | No | No |
| 146 | `dyn_ondevice_accessibility_agent` | `dynamic` | dynamic, full | — | `dynamic.py` | `_dyn_ondevice_accessibility_agent` | No | No |
| 147 | `dyn_p2p_device_tunnel` | `dynamic` | dynamic, full | — | `dynamic.py` | `_dyn_p2p_device_tunnel` | No | No |
| 148 | `dyn_perfetto_query` | `dynamic` | dynamic, full | project.read | `dynamic.py` | `_dyn_perfetto_query` | Yes | Yes |
| 149 | `dyn_perfetto_record` | `dynamic` | dynamic, full | dynamic.device, project.read | `dynamic.py` | `_dyn_perfetto_record` | Yes | Yes |
| 150 | `dyn_qa_scenario_replay` | `dynamic` | dynamic, full | — | `dynamic.py` | `_dyn_qa_scenario_replay` | No | No |
| 151 | `dyn_rasp_bypass_gen` | `dynamic` | dynamic, full | — | `dynamic.py` | `_dyn_rasp_bypass_gen` | No | No |
| 152 | `dyn_rms_hook_generate` | `dynamic` | dynamic, full | — | `dynamic.py` | `_dyn_rms_hook_generate` | Yes | Yes |
| 153 | `dyn_rms_method_override` | `dynamic` | dynamic, full | — | `dynamic.py` | `_dyn_rms_method_override` | No | No |
| 154 | `dyn_scrcpy_frame_capture` | `dynamic` | dynamic, full | — | `dynamic.py` | `_dyn_scrcpy_frame_capture` | Yes | Yes |
| 155 | `dyn_scrcpy_inject_fast` | `dynamic` | dynamic, full | — | `dynamic.py` | `_dyn_scrcpy_inject_fast` | No | No |
| 156 | `dyn_traffic_passive_audit` | `dynamic` | api, dynamic, full | — | `dynamic.py` | `_dyn_traffic_passive_audit` | Yes | Yes |
| 157 | `dyn_virtual_display_start` | `dynamic` | dynamic, full | — | `dynamic.py` | `_dyn_virtual_display_start` | No | No |
| 158 | `dyn_virtual_display_stop` | `dynamic` | dynamic, full | — | `dynamic.py` | `_dyn_virtual_display_stop` | No | No |
| 159 | `dyn_visual_diff_audit` | `dynamic` | dynamic, full, ui | — | `dynamic.py` | `_dyn_visual_diff_audit` | Yes | Yes |
| 160 | `dyn_webview_cdp_attach` | `dynamic` | dynamic, full | dynamic.device, project.read | `dynamic.py` | `_dyn_webview_cdp_attach` | Yes | Yes |
| 161 | `dyn_wireguard_tunnel_start` | `dynamic` | dynamic, full | — | `dynamic.py` | `_dyn_wireguard_tunnel_start` | No | No |
| 162 | `dyn_wireguard_tunnel_stop` | `dynamic` | dynamic, full | — | `dynamic.py` | `_dyn_wireguard_tunnel_stop` | No | No |
| 163 | `dynamic_dump_storage` | `dynamic` | dynamic, full | dynamic.device, project.read | `dynamic.py` | `_dynamic_dump_storage` | Yes | Yes |
| 164 | `dynamic_inject_gadget` | `dynamic` | dynamic, full | android.patch, project.write | `dynamic.py` | `_dynamic_inject_gadget` | No | No |
| 165 | `engine_ghidra_headless_bridge` | `native` | api, core, dynamic, full, swarm, ui | — | `advanced_binary.py` | `_engine_ghidra_headless_bridge` | Yes | Yes |
| 166 | `engine_rizin_cutter_bridge` | `native` | api, core, dynamic, full, swarm, ui | — | `advanced_binary.py` | `_engine_rizin_cutter_bridge` | Yes | Yes |
| 167 | `engine_wasm_plugin_sandbox` | `sandbox` | admin, full | — | `enterprise.py` | `_engine_wasm_plugin_sandbox` | Yes | Yes |
| 168 | `evidence_get` | `evidence` | api, core, dynamic, full, swarm, ui | project.read | `evidence.py` | `_evidence_get` | Yes | Yes |
| 169 | `evidence_list` | `evidence` | api, core, dynamic, full, swarm, ui | project.read | `evidence.py` | `_evidence_list` | Yes | Yes |
| 170 | `evidence_trace_bundle_export` | `evidence` | api, core, dynamic, full, swarm, ui | export.write, project.read | `core_intel.py` | `_evidence_trace_bundle_export` | No | No |
| 171 | `evidence_trace_bundle_verify` | `evidence` | api, core, dynamic, full, swarm, ui | project.read | `core_intel.py` | `_evidence_trace_bundle_verify` | Yes | Yes |
| 172 | `experiment_record` | `evolution` | api, core, dynamic, full, swarm, ui | project.read, project.write | `core_intel.py` | `_experiment_record` | No | No |
| 173 | `experiment_tree_query` | `evolution` | api, core, dynamic, full, swarm, ui | project.read | `core_intel.py` | `_experiment_tree_query` | Yes | Yes |
| 174 | `flutter_dart_snapshot_inspect` | `framework` | core, dynamic, full | — | `frameworks.py` | `_flutter_dart_snapshot_inspect` | Yes | Yes |
| 175 | `flutter_dump_strings` | `framework` | api, core, dynamic, full, swarm, ui | project.read, static.read | `frameworks.py` | `_flutter_dump_strings` | Yes | Yes |
| 176 | `flutter_engine_proxy_patch` | `framework` | core, dynamic, full | — | `frameworks.py` | `_flutter_engine_proxy_patch` | No | No |
| 177 | `flutter_get_symbols` | `framework` | api, core, dynamic, full, swarm, ui | project.read, static.read | `frameworks.py` | `_flutter_get_symbols` | Yes | Yes |
| 178 | `flutter_list_assets` | `framework` | api, core, dynamic, full, swarm, ui | project.read, static.read | `frameworks.py` | `_flutter_list_assets` | Yes | Yes |
| 179 | `flutter_patch_tls` | `framework` | api, core, dynamic, full, swarm, ui | android.patch, project.write | `frameworks.py` | `_flutter_patch_tls` | Yes | Yes |
| 180 | `flutter_ssl_pinning_bypass_gen` | `framework` | core, dynamic, full | — | `frameworks.py` | `_flutter_ssl_pinning_bypass_gen` | Yes | Yes |
| 181 | `forensic_mutation_digest_guard` | `forensics` | admin, full | — | `enterprise.py` | `_forensic_mutation_digest_guard` | Yes | Yes |
| 182 | `framework_get_capabilities` | `framework` | api, core, dynamic, full, swarm, ui | — | `frameworks.py` | `_framework_get_capabilities` | Yes | Yes |
| 183 | `framework_list_detected` | `analysis` | api, core, dynamic, full, minimal, ui | project.read, static.read | `analysis.py` | `_framework_list_detected` | Yes | Yes |
| 184 | `game_godot_pck_extract` | `game` | api, core, dynamic, full, swarm, ui | — | `ui_reconstruction.py` | `_game_godot_pck_extract` | Yes | Yes |
| 185 | `graph_get_neighborhood` | `source` | api, core, dynamic, full, swarm, ui | project.read, static.read | `graph.py` | `_graph_get_neighborhood` | Yes | Yes |
| 186 | `graph_query` | `source` | api, core, dynamic, full, swarm, ui | project.read, static.read | `graph.py` | `_graph_query` | Yes | Yes |
| 187 | `harmony_abc_disassemble` | `platform` | core, full | — | `platform.py` | `_harmony_abc_disassemble` | Yes | Yes |
| 188 | `harmony_hap_inspect` | `platform` | core, full | — | `platform.py` | `_harmony_hap_inspect` | Yes | Yes |
| 189 | `hig_doctor_compliance_audit` | `ui` | api, core, dynamic, full, swarm, ui | project.read, static.read | `ui_reconstruction.py` | `_hig_doctor_compliance_audit` | Yes | Yes |
| 190 | `instrument_start` | `dynamic` | dynamic, full | dynamic.instrument | `dynamic.py` | `_instrument_start` | No | No |
| 191 | `instrument_stop` | `dynamic` | dynamic, full | dynamic.instrument | `dynamic.py` | `_instrument_stop` | No | No |
| 192 | `ioc_export` | `security` | api, core, dynamic, full, swarm, ui | export.raw, project.read, static.read | `security.py` | `_ioc_export` | No | No |
| 193 | `ioc_extract` | `security` | api, core, dynamic, full, swarm, ui | project.read, static.read | `security.py` | `_ioc_extract` | Yes | Yes |
| 194 | `ios_device_interact` | `platform` | dynamic, full | dynamic.device | `platform_ios_dynamic.py` | `_ios_device_interact` | No | No |
| 195 | `ios_device_tree` | `platform` | dynamic, full | dynamic.device | `platform_ios_dynamic.py` | `_ios_device_tree` | Yes | Yes |
| 196 | `ios_ipa_inspect` | `platform` | core, full | — | `platform.py` | `_ios_ipa_inspect` | Yes | Yes |
| 197 | `ios_ipa_signing_inspect` | `platform` | api, core, dynamic, full, swarm, ui | project.read, static.read | `device_ops.py` | `_ios_ipa_signing_inspect` | Yes | Yes |
| 198 | `ios_macho_disassemble` | `platform` | core, full | — | `platform.py` | `_ios_macho_disassemble` | Yes | Yes |
| 199 | `iot_firmware_container_inspect` | `iot` | api, core, dynamic, full, swarm, ui | — | `advanced_binary.py` | `_iot_firmware_container_inspect` | Yes | Yes |
| 200 | `iot_firmware_partition_extract` | `iot` | api, core, dynamic, full, swarm, ui | — | `advanced_binary.py` | `_iot_firmware_partition_extract` | Yes | Yes |
| 201 | `jni_map` | `native` | api, core, dynamic, full, swarm, ui | project.read, static.read | `native.py` | `_jni_map` | Yes | Yes |
| 202 | `kuna_rust_decompile` | `native` | api, core, dynamic, full, swarm, ui | — | `advanced_binary.py` | `_kuna_rust_decompile` | Yes | Yes |
| 203 | `loopx_goal_control_plane` | `swarm` | admin, full, swarm | project.read, project.write | `swarm.py` | `_loopx_goal_control_plane` | No | Yes |
| 204 | `macho_swift_section_parse` | `apple` | api, core, dynamic, full, swarm, ui | — | `advanced_binary.py` | `_macho_swift_section_parse` | Yes | Yes |
| 205 | `malimite_macho_demangle` | `apple` | api, core, dynamic, full, swarm, ui | — | `advanced_binary.py` | `_malimite_macho_demangle` | Yes | Yes |
| 206 | `mcp_mesh_call` | `mcp_mesh` | api, core, dynamic, full, swarm, ui | — | `mcp_mesh.py` | `_mcp_mesh_call` | No | No |
| 207 | `mcp_mesh_connect` | `mcp_mesh` | api, core, dynamic, full, swarm, ui | — | `mcp_mesh.py` | `_mcp_mesh_connect` | No | No |
| 208 | `mcp_mesh_disconnect` | `mcp_mesh` | api, core, dynamic, full, swarm, ui | — | `mcp_mesh.py` | `_mcp_mesh_disconnect` | No | No |
| 209 | `mcp_mesh_inspect` | `mcp_mesh` | api, core, dynamic, full, swarm, ui | — | `mcp_mesh.py` | `_mcp_mesh_inspect` | Yes | Yes |
| 210 | `mcp_mesh_list` | `mcp_mesh` | api, core, dynamic, full, swarm, ui | — | `mcp_mesh.py` | `_mcp_mesh_list` | Yes | Yes |
| 211 | `mcp_mesh_list_tools` | `mcp_mesh` | api, core, dynamic, full, swarm, ui | — | `mcp_mesh.py` | `_mcp_mesh_list_tools` | Yes | Yes |
| 212 | `mcp_mesh_test` | `mcp_mesh` | api, core, dynamic, full, swarm, ui | — | `mcp_mesh.py` | `_mcp_mesh_test` | No | No |
| 213 | `mcp_mesh_toggle` | `mcp_mesh` | api, core, dynamic, full, swarm, ui | — | `mcp_mesh.py` | `_mcp_mesh_toggle` | No | Yes |
| 214 | `mcp_tool_search` | `platform` | api, core, dynamic, full, swarm, ui | — | `platform.py` | `_mcp_tool_search` | Yes | Yes |
| 215 | `memory_lesson_learn` | `evolution` | api, core, dynamic, full, swarm, ui | — | `evolution.py` | `_memory_lesson_learn` | No | No |
| 216 | `memory_lesson_query` | `evolution` | api, core, dynamic, full, swarm, ui | — | `evolution.py` | `_memory_lesson_query` | Yes | Yes |
| 217 | `memory_tideline_sync` | `swarm` | core, full, swarm | project.read, project.write | `swarm.py` | `_memory_tideline_sync` | No | Yes |
| 218 | `nanobot_daemon_ctl` | `automation` | admin, full | — | `advanced_binary.py` | `_nanobot_daemon_ctl` | No | Yes |
| 219 | `nanobot_notify_dispatch` | `automation` | admin, full | — | `advanced_binary.py` | `_nanobot_notify_dispatch` | Yes | Yes |
| 220 | `native_analyze_library` | `native` | api, core, dynamic, full, swarm, ui | project.read, static.read | `native.py` | `_native_analyze_library` | Yes | Yes |
| 221 | `native_gdb_mi_session` | `native` | dynamic, full | — | `advanced_binary.py` | `_native_gdb_mi_session` | No | Yes |
| 222 | `native_get_symbols` | `native` | api, core, dynamic, full, swarm, ui | project.read, static.read | `native.py` | `_native_get_symbols` | Yes | Yes |
| 223 | `native_list_libraries` | `native` | api, core, dynamic, full, swarm, ui | project.read, static.read | `native.py` | `_native_list_libraries` | Yes | Yes |
| 224 | `native_objdump_dwarf_inspect` | `native` | api, core, dynamic, full, swarm, ui | — | `advanced_binary.py` | `_native_objdump_dwarf_inspect` | Yes | Yes |
| 225 | `net_cti_reputation_check` | `api` | api, full | — | `api.py` | `_net_cti_reputation_check` | Yes | Yes |
| 226 | `net_iot_sniffer` | `dynamic` | dynamic, full | — | `dynamic.py` | `_net_iot_sniffer` | Yes | Yes |
| 227 | `net_ip_intel` | `api` | api, full | — | `api.py` | `_net_ip_intel` | Yes | Yes |
| 228 | `net_osint_recon` | `api` | api, full | network.osint | `core_intel.py` | `_net_osint_recon` | Yes | Yes |
| 229 | `net_port_service_audit` | `api` | api, full | network.osint | `core_intel.py` | `_net_port_service_audit` | Yes | Yes |
| 230 | `net_threat_intel_lookup` | `api` | api, full | network.osint | `core_intel.py` | `_net_threat_intel_lookup` | Yes | Yes |
| 231 | `net_web_search` | `api` | api, full | network.osint | `core_intel.py` | `_net_web_search` | Yes | Yes |
| 232 | `objc_helper_macho_reconstruct` | `apple` | api, core, dynamic, full, swarm, ui | — | `advanced_binary.py` | `_objc_helper_macho_reconstruct` | Yes | Yes |
| 233 | `open_setup_ui` | `setup` | api, core, dynamic, full, swarm, ui | — | `setup.py` | `_open_setup_ui` | Yes | Yes |
| 234 | `packer_detect` | `analysis` | api, core, dynamic, full, minimal, ui | project.read, static.read | `analysis.py` | `_packer_detect` | Yes | Yes |
| 235 | `platform_cross_target_compare` | `platform` | core, full | — | `platform.py` | `_platform_cross_target_compare` | Yes | Yes |
| 236 | `platform_host_doctor` | `platform` | admin, api, core, dynamic, full, swarm, ui | project.read | `core_intel.py` | `_platform_host_doctor` | Yes | Yes |
| 237 | `playstore_app_info` | `artifacts` | api, core, dynamic, full, swarm, ui | — | `artifacts.py` | `_playstore_app_info` | Yes | Yes |
| 238 | `playstore_download_app` | `artifacts` | api, core, dynamic, full, swarm, ui | project.write, static.read | `artifacts.py` | `_playstore_download_app` | No | No |
| 239 | `privacy_data_flows` | `security` | api, core, dynamic, full, swarm, ui | project.read, static.read | `security.py` | `_privacy_data_flows` | Yes | Yes |
| 240 | `project_create` | `platform` | api, core, dynamic, full, minimal, ui | — | `platform.py` | `_project_create` | No | No |
| 241 | `project_get` | `platform` | api, core, dynamic, full, minimal, ui | project.read | `platform.py` | `_project_get` | Yes | Yes |
| 242 | `project_list` | `platform` | api, core, dynamic, full, swarm, ui | — | `platform.py` | `_project_list` | Yes | Yes |
| 243 | `quark_score` | `security` | api, core, dynamic, full, swarm, ui | project.read, static.read | `security.py` | `_quark_score` | Yes | Yes |
| 244 | `react_native_inspect_bundle` | `framework` | api, core, dynamic, full, swarm, ui | project.read, static.read | `frameworks.py` | `_react_native_inspect_bundle` | Yes | Yes |
| 245 | `react_native_list_modules` | `framework` | api, core, dynamic, full, swarm, ui | project.read, static.read | `frameworks.py` | `_react_native_list_modules` | Yes | Yes |
| 246 | `rebuild_agents_spec_generate` | `rebuild` | core, full | — | `rebuild.py` | `_rebuild_agents_spec_generate` | Yes | Yes |
| 247 | `rebuild_elf_align_16kb` | `rebuild` | api, core, dynamic, full, swarm, ui | android.patch, project.read | `rebuild.py` | `_rebuild_elf_align_16kb` | No | No |
| 248 | `recipe_describe` | `recipes` | api, core, dynamic, full, swarm, ui | — | `recipes.py` | `_recipe_describe` | Yes | Yes |
| 249 | `recipe_get_run` | `recipes` | api, core, dynamic, full, swarm, ui | — | `recipes.py` | `_recipe_get_run` | Yes | Yes |
| 250 | `recipe_list` | `recipes` | api, core, dynamic, full, swarm, ui | — | `recipes.py` | `_recipe_list` | Yes | Yes |
| 251 | `recipe_run` | `recipes` | api, core, dynamic, full, minimal, ui | — | `recipes.py` | `_recipe_run` | No | No |
| 252 | `recipe_self_evolve` | `evolution` | api, core, dynamic, full, swarm, ui | — | `evolution.py` | `_recipe_self_evolve` | No | No |
| 253 | `reconstruct_clean_arch_lint` | `ui` | api, core, dynamic, full, swarm, ui | — | `ui_reconstruction.py` | `_reconstruct_clean_arch_lint` | Yes | Yes |
| 254 | `report_generate` | `analysis` | api, core, dynamic, full, swarm, ui | export.write, project.read | `analysis.py` | `_report_generate` | No | No |
| 255 | `retdec_native_decompile` | `native` | api, core, dynamic, full, swarm, ui | — | `advanced_binary.py` | `_retdec_native_decompile` | Yes | Yes |
| 256 | `retrace` | `unpacking` | api, core, dynamic, full, swarm, ui | project.read, static.read | `unpacking.py` | `_retrace` | Yes | Yes |
| 257 | `rn_hermes_bundle_extract` | `framework` | core, full | — | `frameworks.py` | `_rn_hermes_bundle_extract` | Yes | Yes |
| 258 | `rn_hermes_native_decompile` | `frameworks` | api, core, dynamic, full, swarm, ui | project.read, static.read | `core_intel.py` | `_rn_hermes_native_decompile` | Yes | Yes |
| 259 | `runtime_get_events` | `dynamic` | dynamic, full | dynamic.instrument | `dynamic.py` | `_runtime_get_events` | Yes | Yes |
| 260 | `runtime_get_logcat` | `dynamic` | dynamic, full | dynamic.device | `dynamic.py` | `_runtime_get_logcat` | Yes | Yes |
| 261 | `sample_enrich` | `security` | api, core, dynamic, full, swarm, ui | llm.external, project.read, static.read | `security.py` | `_sample_enrich` | Yes | Yes |
| 262 | `sbom_generate` | `security` | api, core, dynamic, full, swarm, ui | project.read, static.read | `security.py` | `_sbom_generate` | Yes | Yes |
| 263 | `sdk_inventory` | `security` | api, core, dynamic, full, swarm, ui | project.read, static.read | `security.py` | `_sdk_inventory` | Yes | Yes |
| 264 | `sec_aidl_auth_audit` | `security` | api, core, dynamic, full, swarm, ui | project.read, static.read | `security.py` | `_sec_aidl_auth_audit` | Yes | Yes |
| 265 | `sec_arch_diagram_render` | `security` | admin, full | — | `security.py` | `_sec_arch_diagram_render` | Yes | Yes |
| 266 | `sec_bugbounty_report_format` | `security` | admin, full | — | `security.py` | `_sec_bugbounty_report_format` | Yes | Yes |
| 267 | `sec_cvss_scorecard_generate` | `security` | admin, full | project.read | `security.py` | `_sec_cvss_scorecard_generate` | Yes | Yes |
| 268 | `sec_dalvik_taint_analyze` | `security` | api, core, dynamic, full, swarm, ui | project.read, static.read | `core_intel.py` | `_sec_dalvik_taint_analyze` | Yes | Yes |
| 269 | `sec_dcl_detect` | `security` | api, core, dynamic, full, swarm, ui | project.read, static.read | `security.py` | `_sec_dcl_detect` | Yes | Yes |
| 270 | `sec_http_template_scan` | `security` | api, full | network.osint | `core_intel.py` | `_sec_http_template_scan` | Yes | Yes |
| 271 | `sec_intent_redirection_scan` | `security` | api, core, dynamic, full, swarm, ui | project.read, static.read | `security.py` | `_sec_intent_redirection_scan` | Yes | Yes |
| 272 | `sec_leaked_email_intel` | `security` | api, core, dynamic, full, swarm, ui | — | `security.py` | `_sec_leaked_email_intel` | Yes | Yes |
| 273 | `sec_mastg_procedure_run` | `security` | core, dynamic, full | — | `security.py` | `_sec_mastg_procedure_run` | Yes | Yes |
| 274 | `sec_masvs_audit` | `security` | api, core, dynamic, full, swarm, ui | — | `security.py` | `_sec_masvs_audit` | Yes | Yes |
| 275 | `sec_mobsf_rule_scan` | `security` | api, core, dynamic, full, swarm, ui | project.read, static.read | `security.py` | `_sec_mobsf_rule_scan` | Yes | Yes |
| 276 | `sec_osv_sdk_audit` | `security` | api, core, dynamic, full, swarm, ui | project.read, static.read | `core_intel.py` | `_sec_osv_sdk_audit` | Yes | Yes |
| 277 | `sec_pending_intent_audit` | `security` | api, core, dynamic, full, swarm, ui | project.read, static.read | `security.py` | `_sec_pending_intent_audit` | Yes | Yes |
| 278 | `sec_play_protect_audit` | `security` | api, core, dynamic, full, swarm, ui | project.read, static.read | `security.py` | `_sec_play_protect_audit` | Yes | Yes |
| 279 | `sec_poc_generate` | `security` | api, core, dynamic, full, swarm, ui | — | `security.py` | `_sec_poc_generate` | Yes | Yes |
| 280 | `sec_poc_validate` | `security` | api, core, dynamic, full, swarm, ui | — | `security.py` | `_sec_poc_validate` | Yes | Yes |
| 281 | `sec_rasp_signature_scan` | `security` | core, full | — | `security.py` | `_sec_rasp_signature_scan` | Yes | Yes |
| 282 | `sec_sarif_export` | `security` | admin, full | export.raw, project.read | `security.py` | `_sec_sarif_export` | Yes | Yes |
| 283 | `sec_source_code_review` | `security` | core, full | — | `security.py` | `_sec_source_code_review` | Yes | Yes |
| 284 | `sec_store_compliance_audit` | `security` | api, core, dynamic, full, swarm, ui | project.read, static.read | `core_intel.py` | `_sec_store_compliance_audit` | Yes | Yes |
| 285 | `sec_stride_model` | `security` | api, core, dynamic, full, swarm, ui | project.read | `security.py` | `_sec_stride_model` | Yes | Yes |
| 286 | `sec_verified_secrets_scan` | `security` | api, core, dynamic, full, swarm, ui | project.read, static.read | `core_intel.py` | `_sec_verified_secrets_scan` | Yes | Yes |
| 287 | `security_find_secret_locations` | `security` | api, core, dynamic, full, swarm, ui | project.read, static.read | `security.py` | `_security_find_secret_locations` | Yes | Yes |
| 288 | `security_get_findings` | `security` | api, core, dynamic, full, swarm, ui | project.read, static.read | `security.py` | `_security_get_findings` | Yes | Yes |
| 289 | `security_scan_static` | `security` | api, core, dynamic, full, swarm, ui | project.read, static.read | `security.py` | `_security_scan_static` | Yes | Yes |
| 290 | `session_handoff_create` | `session` | api, core, dynamic, full, swarm, ui | project.read | `session_control.py` | `_session_handoff_create` | No | Yes |
| 291 | `session_handoff_get` | `session` | api, core, dynamic, full, swarm, ui | project.read | `session_control.py` | `_session_handoff_get` | Yes | Yes |
| 292 | `setup_reopen_request` | `setup` | api, core, dynamic, full, swarm, ui | — | `setup.py` | `_setup_reopen_request` | No | Yes |
| 293 | `setup_skip_register` | `setup` | api, core, dynamic, full, swarm, ui | — | `setup.py` | `_setup_skip_register` | No | No |
| 294 | `setup_state_get` | `setup` | api, core, dynamic, full, swarm, ui | — | `setup.py` | `_setup_state_get` | Yes | Yes |
| 295 | `shizuku_privileged_exec` | `dynamic` | core, full | — | `dynamic.py` | `_shizuku_privileged_exec` | No | No |
| 296 | `skill_get` | `skills` | api, core, dynamic, full, swarm, ui | — | `recipes.py` | `_skill_get` | Yes | Yes |
| 297 | `skill_list` | `skills` | api, core, dynamic, full, swarm, ui | — | `recipes.py` | `_skill_list` | Yes | Yes |
| 298 | `skill_validate_all` | `skills` | api, core, dynamic, full, swarm, ui | — | `workflow_rigor.py` | `_skill_validate_all` | Yes | Yes |
| 299 | `skills_procedure_patch` | `evolution` | api, core, dynamic, full, swarm, ui | — | `evolution.py` | `_skills_procedure_patch` | No | No |
| 300 | `skills_procedure_read` | `evolution` | api, core, dynamic, full, swarm, ui | — | `evolution.py` | `_skills_procedure_read` | Yes | Yes |
| 301 | `skills_procedure_save` | `evolution` | api, core, dynamic, full, swarm, ui | — | `evolution.py` | `_skills_procedure_save` | No | No |
| 302 | `skip_swift_framework_inspect` | `framework` | core, full | — | `frameworks.py` | `_skip_swift_framework_inspect` | Yes | Yes |
| 303 | `smart_orchestrate` | `agents` | api, core, dynamic, full, swarm, ui | — | `orchestrator.py` | `_smart_orchestrate` | Yes | Yes |
| 304 | `sop_pipeline_execute` | `swarm` | core, full, swarm | project.read | `swarm.py` | `_sop_pipeline_execute` | Yes | Yes |
| 305 | `source_find_references` | `source` | api, core, dynamic, full, swarm, ui | project.read, static.read | `analysis.py` | `_source_find_references` | Yes | Yes |
| 306 | `source_get_callees` | `source` | api, core, dynamic, full, swarm, ui | project.read, static.read | `analysis.py` | `_source_get_callees` | Yes | Yes |
| 307 | `source_get_callers` | `source` | api, core, dynamic, full, swarm, ui | project.read, static.read | `analysis.py` | `_source_get_callers` | Yes | Yes |
| 308 | `source_get_class` | `source` | api, core, dynamic, full, swarm, ui | project.read, static.read | `analysis.py` | `_source_get_class` | Yes | Yes |
| 309 | `source_get_file` | `source` | api, core, dynamic, full, swarm, ui | project.read, static.read | `analysis.py` | `_source_get_file` | Yes | Yes |
| 310 | `source_get_hierarchy` | `source` | api, core, dynamic, full, swarm, ui | project.read, static.read | `graph.py` | `_source_get_hierarchy` | Yes | Yes |
| 311 | `source_get_method` | `source` | api, core, dynamic, full, swarm, ui | project.read, static.read | `analysis.py` | `_source_get_method` | Yes | Yes |
| 312 | `source_get_passage` | `source` | api, core, dynamic, full, swarm, ui | static.read | `source_search_xerj.py` | `_source_get_passage` | Yes | Yes |
| 313 | `source_get_smali` | `source` | api, core, dynamic, full, swarm, ui | project.read, static.read | `analysis.py` | `_source_get_smali` | Yes | Yes |
| 314 | `source_get_xrefs` | `source` | api, core, dynamic, full, swarm, ui | project.read, static.read | `graph.py` | `_source_get_xrefs` | Yes | Yes |
| 315 | `source_hybrid_search` | `source` | api, core, dynamic, full, swarm, ui | static.read | `source_search_xerj.py` | `_source_hybrid_search` | Yes | Yes |
| 316 | `source_index_build` | `source` | api, core, dynamic, full, swarm, ui | static.read | `source_search_xerj.py` | `_source_index_build` | No | Yes |
| 317 | `source_rename_symbol` | `source` | api, core, dynamic, full, swarm, ui | project.read, project.write | `analysis.py` | `_source_rename_symbol` | No | No |
| 318 | `source_search` | `source` | api, core, dynamic, full, swarm, ui | project.read, static.read | `analysis.py` | `_source_search` | Yes | Yes |
| 319 | `stitch_design_spec_export` | `ui` | api, core, dynamic, full, swarm, ui | project.read, static.read | `ui_reconstruction.py` | `_stitch_design_spec_export` | Yes | Yes |
| 320 | `stitch_ui_modernize` | `ui` | api, core, dynamic, full, swarm, ui | project.read, static.read | `ui_reconstruction.py` | `_stitch_ui_modernize` | Yes | Yes |
| 321 | `subagent_deerflow_spawn` | `swarm` | core, full, swarm | project.read, project.write | `swarm.py` | `_subagent_deerflow_spawn` | No | Yes |
| 322 | `swarm_blackboard_post` | `swarm` | core, full, swarm | project.read, project.write | `swarm.py` | `_swarm_blackboard_post` | No | Yes |
| 323 | `swarm_blackboard_read` | `swarm` | core, full, swarm | project.read | `swarm.py` | `_swarm_blackboard_read` | Yes | Yes |
| 324 | `swarm_budget_meter` | `swarm` | admin, full, swarm | project.read | `swarm.py` | `_swarm_budget_meter` | No | Yes |
| 325 | `swarm_edict_gate_evaluate` | `swarm` | admin, full, swarm | project.read | `swarm.py` | `_swarm_edict_gate_evaluate` | Yes | Yes |
| 326 | `swarm_org_govern` | `swarm` | admin, full, swarm | project.read | `swarm.py` | `_swarm_org_govern` | No | Yes |
| 327 | `termux_ondevice_binary_bundle` | `dynamic` | core, full | — | `dynamic.py` | `_termux_ondevice_binary_bundle` | No | No |
| 328 | `termux_proot_workspace_manage` | `platform` | core, full | — | `platform.py` | `_termux_proot_workspace_manage` | No | No |
| 329 | `termux_workspace_harness` | `dynamic` | core, dynamic, full | — | `dynamic.py` | `_termux_workspace_harness` | No | No |
| 330 | `test_generate` | `rebuild` | api, core, dynamic, full, swarm, ui | project.read, static.read | `rebuild.py` | `_test_generate` | Yes | Yes |
| 331 | `test_run` | `rebuild` | api, core, dynamic, full, swarm, ui | dynamic.device, project.read | `rebuild.py` | `_test_run` | No | No |
| 332 | `tool_manager_auto_path` | `toolchain` | api, core, dynamic, full, swarm, ui | — | `toolchain.py` | `_tool_manager_auto_path` | No | Yes |
| 333 | `tool_manager_delete` | `toolchain` | api, core, dynamic, full, swarm, ui | — | `toolchain.py` | `_tool_manager_delete` | No | No |
| 334 | `tool_manager_download` | `toolchain` | api, core, dynamic, full, swarm, ui | — | `toolchain.py` | `_tool_manager_download` | No | No |
| 335 | `tool_manager_list` | `toolchain` | api, core, dynamic, full, swarm, ui | — | `toolchain.py` | `_tool_manager_list` | Yes | Yes |
| 336 | `tool_manager_status` | `toolchain` | api, core, dynamic, full, swarm, ui | — | `toolchain.py` | `_tool_manager_status` | Yes | Yes |
| 337 | `tool_manager_verify` | `toolchain` | api, core, dynamic, full, swarm, ui | — | `toolchain.py` | `_tool_manager_verify` | Yes | Yes |
| 338 | `tv_ui_redesign` | `wireless_tv` | api, core, dynamic, full, swarm, ui | — | `wireless_tv.py` | `_tv_ui_redesign` | No | No |
| 339 | `ui_banner_generate` | `ui` | full, ui | — | `ui.py` | `_ui_banner_generate` | Yes | Yes |
| 340 | `ui_bento_grid_summary_render` | `ui` | api, core, dynamic, full, swarm, ui | — | `ui_reconstruction.py` | `_ui_bento_grid_summary_render` | Yes | Yes |
| 341 | `ui_capture_screenshot` | `ui` | full, ui | dynamic.device, project.read | `ui.py` | `_ui_capture_screenshot` | No | No |
| 342 | `ui_compact_snapshot` | `ui` | full, ui | project.read, static.read | `core_intel.py` | `_ui_compact_snapshot` | Yes | Yes |
| 343 | `ui_compare_screens` | `ui` | full, ui | project.read, static.read | `ui.py` | `_ui_compare_screens` | Yes | Yes |
| 344 | `ui_get_coverage` | `ui` | full, ui | project.read, static.read | `ui.py` | `_ui_get_coverage` | Yes | Yes |
| 345 | `ui_get_hierarchy` | `ui` | full, ui | project.read, static.read | `ui.py` | `_ui_get_hierarchy` | Yes | Yes |
| 346 | `ui_get_ocr` | `ui` | full, ui | project.read, static.read | `ui.py` | `_ui_get_ocr` | Yes | Yes |
| 347 | `ui_get_screen` | `ui` | full, ui | project.read, static.read | `ui.py` | `_ui_get_screen` | Yes | Yes |
| 348 | `ui_get_source_correlations` | `ui` | full, ui | project.read, static.read | `ui.py` | `_ui_get_source_correlations` | Yes | Yes |
| 349 | `ui_icon_generate` | `ui` | full, ui | — | `ui.py` | `_ui_icon_generate` | Yes | Yes |
| 350 | `ui_liquid_glass_widget_gen` | `ui` | api, core, dynamic, full, swarm, ui | — | `ui_reconstruction.py` | `_ui_liquid_glass_widget_gen` | Yes | Yes |
| 351 | `ui_list_assets` | `ui` | full, ui | project.read, static.read | `ui.py` | `_ui_list_assets` | Yes | Yes |
| 352 | `ui_list_screens` | `ui` | full, ui | project.read, static.read | `ui.py` | `_ui_list_screens` | Yes | Yes |
| 353 | `ui_multi_viewport_match` | `ui` | api, core, dynamic, full, swarm, ui | — | `ui_reconstruction.py` | `_ui_multi_viewport_match` | Yes | Yes |
| 354 | `ui_notification_icon_audit` | `ui` | full, ui | — | `ui.py` | `_ui_notification_icon_audit` | Yes | Yes |
| 355 | `ui_notification_icon_generate` | `ui` | full, ui | — | `ui.py` | `_ui_notification_icon_generate` | Yes | Yes |
| 356 | `ui_parity_diff` | `ui` | full, ui | — | `ui.py` | `_ui_parity_diff` | Yes | Yes |
| 357 | `ui_record_transition` | `ui` | full, ui | dynamic.device, project.read | `ui.py` | `_ui_record_transition` | No | No |
| 358 | `ui_redesign_generate` | `ui` | full, ui | project.read | `ui.py` | `_ui_redesign_generate` | Yes | Yes |
| 359 | `ui_runtime_capture` | `ui` | full, ui | dynamic.device, project.read | `ui.py` | `_ui_runtime_capture` | No | No |
| 360 | `ui_start_capture_session` | `ui` | full, ui | dynamic.device, project.read | `ui.py` | `_ui_start_capture_session` | No | No |
| 361 | `ui_to_code` | `ui` | full, ui | export.raw, project.read | `ui.py` | `_ui_to_code` | Yes | Yes |
| 362 | `ui_tree_screenshot_fuse` | `ui` | dynamic, full, ui | — | `ui.py` | `_ui_tree_screenshot_fuse` | Yes | Yes |
| 363 | `ui_visual_compare` | `ui` | full, ui | project.read | `ui.py` | `_ui_visual_compare` | Yes | Yes |
| 364 | `ui_visual_grounding_navigate` | `ui` | dynamic, full, ui | — | `ui.py` | `_ui_visual_grounding_navigate` | Yes | Yes |
| 365 | `ui_webview_inspect` | `ui` | full, ui | dynamic.device, project.read | `ui.py` | `_ui_webview_inspect` | Yes | Yes |
| 366 | `ui_xml_semantic_modernize` | `ui` | full, ui | — | `ui.py` | `_ui_xml_semantic_modernize` | Yes | Yes |
| 367 | `unity_dump_metadata` | `framework` | api, core, dynamic, full, swarm, ui | project.read, static.read | `frameworks.py` | `_unity_dump_metadata` | Yes | Yes |
| 368 | `unity_get_metadata` | `framework` | api, core, dynamic, full, swarm, ui | project.read, static.read | `frameworks.py` | `_unity_get_metadata` | Yes | Yes |
| 369 | `unity_list_assets` | `framework` | api, core, dynamic, full, swarm, ui | project.read, static.read | `frameworks.py` | `_unity_list_assets` | Yes | Yes |
| 370 | `unpack_extract` | `unpacking` | api, core, dynamic, full, swarm, ui | export.write, project.read, static.read | `unpacking.py` | `_unpack_extract` | No | No |
| 371 | `unpack_verify` | `unpacking` | api, core, dynamic, full, swarm, ui | project.read, static.read | `unpacking.py` | `_unpack_verify` | No | No |
| 372 | `untrusted_content_shield` | `vault_shield` | api, core, dynamic, full, swarm, ui | — | `vault_shield.py` | `_untrusted_content_shield` | Yes | Yes |
| 373 | `vault_secret_inject` | `vault_shield` | api, core, dynamic, full, swarm, ui | — | `vault_shield.py` | `_vault_secret_inject` | No | Yes |
| 374 | `vault_secret_store` | `vault_shield` | api, core, dynamic, full, swarm, ui | — | `vault_shield.py` | `_vault_secret_store` | No | No |
| 375 | `verify_behavior` | `rebuild` | api, core, dynamic, full, swarm, ui | dynamic.device, project.read | `rebuild.py` | `_verify_behavior` | Yes | Yes |
| 376 | `visual_screendiff_verify` | `wireless_tv` | api, core, dynamic, full, swarm, ui | — | `wireless_tv.py` | `_visual_screendiff_verify` | Yes | Yes |
| 377 | `vulnerability_scan` | `security` | api, core, dynamic, full, swarm, ui | project.read, static.read | `security.py` | `_vulnerability_scan` | Yes | Yes |
| 378 | `warp_block_session_manage` | `platform` | core, full | — | `platform.py` | `_warp_block_session_manage` | No | No |
| 379 | `wasm_decompile` | `source` | api, core, dynamic, full, swarm, ui | — | `analysis.py` | `_wasm_decompile` | Yes | Yes |
| 380 | `wireless_apk_push` | `wireless_tv` | api, core, dynamic, full, swarm, ui | — | `wireless_tv.py` | `_wireless_apk_push` | No | No |
| 381 | `wireless_device_connect` | `wireless_tv` | api, core, dynamic, full, swarm, ui | — | `wireless_tv.py` | `_wireless_device_connect` | No | No |
| 382 | `wireless_device_status` | `wireless_tv` | api, core, dynamic, full, swarm, ui | — | `wireless_tv.py` | `_wireless_device_status` | Yes | Yes |
| 383 | `wireless_perf_benchmark` | `wireless_tv` | api, core, dynamic, full, swarm, ui | — | `wireless_tv.py` | `_wireless_perf_benchmark` | Yes | Yes |
| 384 | `workflow_completion_gate_verify` | `workflow` | api, core, dynamic, full, swarm, ui | project.read | `workflow_rigor.py` | `_workflow_completion_gate_verify` | Yes | Yes |
| 385 | `workflow_debug_session_step` | `workflow` | api, core, dynamic, full, swarm, ui | project.read | `workflow_rigor.py` | `_workflow_debug_session_step` | No | Yes |
| 386 | `workflow_parallel_triage_run` | `workflow` | api, core, dynamic, full, swarm, ui | — | `workflow_rigor.py` | `_workflow_parallel_triage_run` | Yes | Yes |
| 387 | `yara_scan` | `security` | api, core, dynamic, full, swarm, ui | project.read, static.read | `security.py` | `_yara_scan` | Yes | Yes |
