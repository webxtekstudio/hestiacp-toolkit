<?php
// Prevent direct execution outside HestiaCP
if (!defined("HESTIA_DIR_BIN")) {
	http_response_code(404);
	exit();
}

$gm_data = $gm_page_data ?? [];
$gm_payload = $gm_data["payload"] ?? [];
$gm_is_effective_admin = array_key_exists("isEffectiveAdmin", $gm_data)
	? !empty($gm_data["isEffectiveAdmin"])
	: !empty($gm_payload["is_admin"]);
$gm_is_admin = $gm_is_effective_admin && !empty($gm_payload["is_admin"]);
$gm_read_only = array_key_exists("readOnly", $gm_data)
	? !empty($gm_data["readOnly"])
	: !empty($read_only);
$gm_actor = (string) ($gm_payload["actor"] ?? $user_plain ?? "");
$gm_expected_is_admin = $gm_is_admin ? "1" : "0";
$gm_expected_scope = $gm_is_admin ? "admin" : "user";
$gm_settings = $gm_payload["settings"] ?? [];
$gm_vault = $gm_payload["vault"] ?? [];
$gm_vault_active = $gm_vault["active"] ?? [];
$gm_mirrors = $gm_payload["mirrors"] ?? [];
$gm_users = $gm_data["users"] ?? [$gm_actor];
$gm_allow_user = !empty($gm_settings["allow_user_mirrors"]);
$gm_can_add = !$gm_read_only && ($gm_is_admin || $gm_allow_user);
$gm_csrf = (string) ($_SESSION["token"] ?? "");
$gm_ok_msg = (string) ($_SESSION["ok_msg"] ?? "");
unset($_SESSION["ok_msg"]);
$gm_error_msg = (string) ($_SESSION["gm_error_msg"] ?? "");
unset($_SESSION["gm_error_msg"]);
$gm_pat_configured = !empty($gm_vault_active["has_pat"]);
$gm_ssh_configured = !empty($gm_vault_active["has_ssh_key"]);
$gm_vault_profiles = is_array($gm_vault["profiles"] ?? null) ? $gm_vault["profiles"] : [];
if (empty($gm_vault_profiles) && ($gm_pat_configured || $gm_ssh_configured)) {
	$gm_vault_profiles = [array_merge(["profile" => "default", "mirror_count" => 0], $gm_vault_active)];
}
$gm_pat_profiles = array_values(array_filter($gm_vault_profiles, function ($p) {
	return !empty($p["has_pat"]);
}));
$gm_pat_configured = count($gm_pat_profiles) > 0 || $gm_pat_configured;
$gm_ssh_profiles = array_values(array_filter($gm_vault_profiles, function ($p) {
	return !empty($p["has_ssh_key"]);
}));
$gm_ssh_configured = count($gm_ssh_profiles) > 0 || $gm_ssh_configured;
$gm_user_quotas = ($gm_is_admin && is_array($gm_payload["user_quotas"] ?? null)) ? $gm_payload["user_quotas"] : [];
$gm_effective_quotas = is_array($gm_payload["effective_quotas"] ?? null)
	? $gm_payload["effective_quotas"]
	: ["max_mirrors" => (int) ($gm_settings["max_user_mirrors"] ?? 10), "max_accounts" => (int) ($gm_settings["max_user_accounts"] ?? 3)];
$gm_max_user_mirrors = (int) ($gm_effective_quotas["max_mirrors"] ?? ($gm_settings["max_user_mirrors"] ?? 10));
$gm_max_user_accounts = (int) ($gm_effective_quotas["max_accounts"] ?? ($gm_settings["max_user_accounts"] ?? 3));
$gm_user_at_account_limit = (!$gm_is_admin && count($gm_vault_profiles) >= $gm_max_user_accounts);
$gm_selected_theme = !empty($_SESSION["userTheme"]) ? (string) $_SESSION["userTheme"] : (string) ($_SESSION["THEME"] ?? "default");
$gm_theme_class = ($gm_selected_theme === "dark") ? "gm-theme-dark" : "gm-theme-light";
$gm_selected_account = $gm_is_admin ? (string) ($gm_data["selectedAccount"] ?? "") : "";
$gm_account_counts = [];
foreach ($gm_mirrors as $gm_m_item) {
	$gm_acc_name = trim((string) ($gm_m_item["user"] ?? ""));
	if ($gm_acc_name !== "") {
		$gm_account_counts[$gm_acc_name] = ($gm_account_counts[$gm_acc_name] ?? 0) + 1;
	}
}
ksort($gm_account_counts, SORT_NATURAL | SORT_FLAG_CASE);
if ($gm_selected_account !== "" && !array_key_exists($gm_selected_account, $gm_account_counts)) {
	foreach ($gm_account_counts as $gm_acc_key => $_unused_cnt) {
		if (strcasecmp($gm_selected_account, $gm_acc_key) === 0) {
			$gm_selected_account = $gm_acc_key;
			break;
		}
	}
	if (!array_key_exists($gm_selected_account, $gm_account_counts)) {
		$gm_selected_account = "";
	}
}

function gm_fmt_bytes_parts($bytes): array {
	$b = (int) $bytes;
	if ($b <= 0) {
		return ["val" => "0.00", "unit" => "mb"];
	}
	if ($b < 1048576) {
		return ["val" => number_format($b / 1024, 1, ".", ""), "unit" => "kb"];
	}
	if ($b < 1073741824) {
		return ["val" => number_format($b / 1048576, 1, ".", ""), "unit" => "mb"];
	}
	return ["val" => number_format($b / 1073741824, 2, ".", ""), "unit" => "gb"];
}

function gm_fmt_short_date($raw): string {
	$s = trim((string) $raw);
	if ($s === "") {
		return "";
	}
	$ts = strtotime($s);
	if ($ts === false) {
		return $s;
	}
	return date("Y-m-d H:i", $ts);
}

function gm_fmt_schedule($raw): string {
	$s = strtolower(trim((string) $raw));
	if (str_starts_with($s, "cron:")) {
		return str_replace("_", " ", substr($s, 5));
	}
	$map = [
		"daily" => _("Daily"),
		"12h" => _("12h"),
		"6h" => _("6h"),
		"weekly" => _("Weekly"),
		"manual" => _("Manual"),
		"inherit" => _("Default"),
	];
	return $map[$s] ?? ($s !== "" ? $s : _("Daily"));
}

function gm_parse_cron_parts($raw): array {
	$s = strtolower(trim((string) $raw));
	if (str_starts_with($s, "cron:")) {
		$parts = explode("_", substr($s, 5));
		if (count($parts) === 5) {
			return $parts;
		}
	}
	return ["30", "1", "*", "*", "*"];
}

function gm_info_btn(string $text): string {
	return '<button type="button" class="gm-info-btn" data-info="' .
		tohtml($text) .
		'" aria-label="' .
		tohtml(_("Information")) .
		'"><span class="gm-info-glyph" aria-hidden="true">i</span></button>';
}

$gm_def_sched = strtolower(trim((string) ($gm_settings["default_schedule"] ?? "daily")));
$gm_def_is_cron = str_starts_with($gm_def_sched, "cron:");
$gm_def_cron_parts = gm_parse_cron_parts($gm_def_sched);
?>
<style>
@media (min-width: 960px) {
	.toolbar .toolbar-buttons .button {
		white-space: nowrap;
		padding-left: 8px;
		padding-right: 8px;
		margin-right: 6px;
	}
	.toolbar .toolbar-buttons .button:last-child {
		margin-right: 0;
	}
	.toolbar .toolbar-sorting-toggle {
		white-space: nowrap;
	}
	.toolbar .toolbar-sorting form .form-select {
		max-width: 145px;
	}
	.toolbar .toolbar-search .form-control {
		max-width: 135px;
	}
}
.gm-banner {
	--gm-b-accent: var(--color-text-link, #4fabe9);
	--gm-b-bg: rgba(79, 171, 233, 0.10);
	--gm-b-border: rgba(79, 171, 233, 0.28);
	--gm-b-icon: var(--color-text-link, #4fabe9);
	display: flex;
	align-items: center;
	gap: 12px;
	flex-wrap: wrap;
	margin: 14px 20px;
	padding: 11px 14px;
	border-radius: var(--border-radius-base, 4px);
	border: 1px solid var(--gm-b-border);
	border-left: 3px solid var(--gm-b-accent);
	background: var(--gm-b-bg);
	color: var(--color-text-heading, #4b4b4b);
	font-size: 0.85rem;
	line-height: 1.45;
}
@media (min-width: 1024px) {
	.gm-banner {
		margin: 14px 0;
	}
}
.gm-banner-success {
	--gm-b-accent: #3fb950;
	--gm-b-bg: rgba(63, 185, 80, 0.10);
	--gm-b-border: rgba(63, 185, 80, 0.28);
	--gm-b-icon: #2f9e44;
}
.gm-banner-info {
	--gm-b-accent: var(--color-text-link, #4fabe9);
	--gm-b-bg: rgba(79, 171, 233, 0.10);
	--gm-b-border: rgba(79, 171, 233, 0.28);
	--gm-b-icon: var(--color-text-link, #4fabe9);
}
.gm-banner-warning {
	--gm-b-accent: #d29922;
	--gm-b-bg: rgba(210, 153, 34, 0.11);
	--gm-b-border: rgba(210, 153, 34, 0.30);
	--gm-b-icon: #b0780c;
}
.gm-banner-danger {
	--gm-b-accent: var(--alert-danger-color, #d13535);
	--gm-b-bg: rgba(209, 53, 53, 0.11);
	--gm-b-border: rgba(209, 53, 53, 0.28);
	--gm-b-icon: #c93b3b;
}
.gm-theme-dark .gm-banner-success { --gm-b-icon: #4ac26b; }
.gm-theme-dark .gm-banner-warning { --gm-b-icon: #e3b341; }
.gm-theme-dark .gm-banner-danger  { --gm-b-icon: #f47067; }
.gm-banner-icon {
	flex: none;
	font-size: 1rem;
	line-height: 1;
	color: var(--gm-b-icon);
}
.gm-banner-text {
	flex: 1 1 240px;
	min-width: 0;
	margin: 0;
	overflow-wrap: anywhere;
}
.gm-banner-actions {
	margin: 0;
	flex: none;
}
.gm-banner-dismiss {
	flex: none;
	display: inline-flex;
	align-items: center;
	justify-content: center;
	width: 26px;
	height: 26px;
	padding: 0;
	border: 0;
	border-radius: var(--border-radius-base, 4px);
	background: transparent;
	color: var(--color-text, #7c7c7c);
	cursor: pointer;
	transition: background-color 0.15s ease, color 0.15s ease;
}
.gm-banner-dismiss:hover,
.gm-banner-dismiss:focus-visible {
	background: rgba(128, 128, 128, 0.18);
	color: var(--color-text-heading, #4b4b4b);
	outline: none;
}
.gm-banner.is-dismissing {
	opacity: 0;
	transition: opacity 0.15s ease;
}
.gm-picker-state {
	padding: 14px 16px;
}
.gm-mirror-row .inline-alert,
.gm-repo-picker-list .inline-alert {
	margin-top: 5px;
	margin-right: 0;
	font-size: 0.76rem;
	font-weight: 500;
	line-height: 1.4;
	gap: 6px;
	align-items: flex-start;
}
.gm-repo-picker-list .inline-alert {
	margin-top: 0;
	font-size: 0.82rem;
	line-height: 1.45;
	gap: 8px;
}
.gm-mirror-row .inline-alert .fas,
.gm-repo-picker-list .inline-alert .fas {
	margin: 2px 0 0;
	flex-shrink: 0;
}
.gm-mirror-row .inline-alert > span,
.gm-repo-picker-list .inline-alert > span {
	min-width: 0;
	overflow-wrap: anywhere;
}
.gm-theme-light .inline-alert-warning {
	color: #9a6700;
}
.gm-theme-dark .inline-alert-warning {
	color: #e3b341;
}
.gm-vault-meta {
	margin-top: 5px;
}
.gm-cron-hint {
	margin-top: 6px;
}
.gm-repo-meta {
	font-style: normal;
	line-height: 1.4;
	margin-top: 2px;
	display: block;
}
.gm-row-btn {
	background: transparent;
	border: 0;
	padding: 0;
	cursor: pointer;
	font: inherit;
	color: inherit;
}
dialog.modal.gm-modal {
	max-width: 720px;
	width: 92vw;
	max-height: 86vh;
	padding: 0;
	margin: auto;
	overflow: hidden;
}
dialog.modal.gm-modal.gm-modal-sm {
	max-width: 460px;
}
dialog.modal.gm-modal.gm-theme-dark {
	color-scheme: dark;
}
dialog.modal.gm-modal.gm-theme-light {
	color-scheme: light;
}
.gm-modal-frame {
	display: flex;
	flex-direction: column;
	max-height: 86vh;
	overflow: hidden;
}
.gm-modal-head {
	flex: none;
	display: flex;
	align-items: center;
	justify-content: space-between;
	gap: 12px;
	padding: 14px 20px;
	border-bottom: 1px solid rgba(128, 128, 128, 0.25);
}
.gm-modal-head .modal-title {
	padding: 0;
	text-align: left;
	margin: 0;
}
.gm-modal-body {
	flex: 1 1 auto;
	overflow-y: auto;
	padding: 16px 20px;
	scrollbar-width: thin;
	scrollbar-color: rgba(140, 140, 140, 0.45) transparent;
}
.gm-modal-body::-webkit-scrollbar,
.gm-repo-picker-list::-webkit-scrollbar,
.gm-log-pre::-webkit-scrollbar {
	width: 7px;
	height: 7px;
}
.gm-modal-body::-webkit-scrollbar-track,
.gm-repo-picker-list::-webkit-scrollbar-track,
.gm-log-pre::-webkit-scrollbar-track {
	background: transparent;
}
.gm-modal-body::-webkit-scrollbar-thumb,
.gm-repo-picker-list::-webkit-scrollbar-thumb,
.gm-log-pre::-webkit-scrollbar-thumb {
	background: rgba(140, 140, 140, 0.42);
	border-radius: 4px;
}
.gm-modal-body::-webkit-scrollbar-thumb:hover,
.gm-repo-picker-list::-webkit-scrollbar-thumb:hover,
.gm-log-pre::-webkit-scrollbar-thumb:hover {
	background: rgba(140, 140, 140, 0.65);
}
.gm-modal-frame .modal-options {
	flex: none;
	gap: 10px;
	padding: 12px 20px;
}
.gm-grid-2 {
	display: grid;
	grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
	gap: 12px;
}
.gm-field {
	margin-bottom: 12px;
}
.gm-repo-picker-list {
	max-height: 210px;
	overflow-y: auto;
	border: 1px solid rgba(128, 128, 128, 0.3);
	border-radius: var(--border-radius-base, 4px);
	margin-top: 8px;
	scrollbar-width: thin;
	scrollbar-color: rgba(140, 140, 140, 0.45) transparent;
}
.gm-repo-item {
	padding: 9px 12px;
	border-bottom: 1px solid rgba(128, 128, 128, 0.2);
	cursor: pointer;
	display: flex;
	justify-content: space-between;
	align-items: center;
	gap: 10px;
}
.gm-repo-item:last-child {
	border-bottom: none;
}
.gm-repo-item:hover {
	background: rgba(79, 171, 233, 0.12);
}
.gm-repo-item.is-selected {
	background: rgba(79, 171, 233, 0.22);
	outline: 1px solid rgba(79, 171, 233, 0.55);
}
.gm-tag {
	display: inline-flex;
	align-items: center;
	gap: 4px;
	padding: 1px 7px;
	font-size: 0.72rem;
	font-weight: 600;
	border-radius: var(--border-radius-base, 4px);
	border: 1px solid rgba(128, 128, 128, 0.35);
	opacity: 0.9;
}
.gm-tag-ok {
	border-color: rgba(83, 186, 85, 0.55);
	color: var(--icon-color-green, #53ba55);
}
.gm-tag-warn {
	border-color: rgba(210, 153, 34, 0.55);
	color: #9a6700;
}
.gm-theme-dark .gm-tag-warn {
	color: #e3b341;
}
.gm-ignore-picker-list {
	max-height: 165px;
}
.gm-chip-list {
	display: flex;
	flex-wrap: wrap;
	gap: 6px;
	margin: 6px 0 8px;
	min-height: 24px;
	align-items: center;
}
.gm-chip {
	display: inline-flex;
	align-items: center;
	gap: 6px;
	padding: 3px 8px;
	font-size: 0.78rem;
	font-weight: 600;
	border-radius: var(--border-radius-base, 4px);
	border: 1px solid rgba(128, 128, 128, 0.35);
	background: rgba(128, 128, 128, 0.10);
}
.gm-chip-id {
	font-family: var(--font-family-monospace, monospace);
	font-size: 0.72rem;
	font-weight: 400;
	opacity: 0.72;
}
.gm-chip-remove {
	display: inline-flex;
	align-items: center;
	justify-content: center;
	background: transparent;
	border: 0;
	padding: 0 2px;
	color: inherit;
	opacity: 0.75;
	cursor: pointer;
	font-size: 0.85rem;
	line-height: 1;
}
.gm-chip-remove:hover,
.gm-chip-remove:focus-visible {
	opacity: 1;
	color: var(--icon-color-red, #d13535);
	outline: none;
}
.gm-log-pre {
	font-family: var(--font-family-monospace, monospace);
	font-size: 0.78rem;
	line-height: 1.45;
	padding: 12px;
	border: 1px solid rgba(128, 128, 128, 0.28);
	border-radius: var(--border-radius-base, 4px);
	background: rgba(0, 0, 0, 0.24);
	max-height: 360px;
	overflow: auto;
	white-space: pre-wrap;
	word-break: break-word;
	scrollbar-width: thin;
	scrollbar-color: rgba(140, 140, 140, 0.45) transparent;
}
.gm-theme-light .gm-log-pre {
	background: rgba(0, 0, 0, 0.04);
}
#gm-mirrors-table .units-table-header .units-table-cell {
	white-space: nowrap;
	vertical-align: middle;
}
.gm-th-label {
	display: inline-flex;
	align-items: center;
	justify-content: center;
	gap: 5px;
	white-space: nowrap;
	line-height: 1.2;
}
.gm-info-btn {
	display: inline-flex;
	align-items: center;
	justify-content: center;
	flex: none;
	width: 14px;
	height: 14px;
	padding: 0;
	margin-left: 4px;
	border-radius: 50%;
	border: 1px solid currentColor;
	background: transparent;
	color: inherit;
	font-family: inherit;
	font-size: 9px;
	font-weight: 700;
	font-style: normal;
	line-height: 1;
	opacity: 0.48;
	cursor: help;
	vertical-align: middle;
	transition: opacity 0.15s ease, color 0.15s ease, border-color 0.15s ease;
}
.gm-th-label .gm-info-btn {
	margin-left: 0;
}
.gm-info-btn:hover,
.gm-info-btn:focus-visible,
.gm-info-btn.is-active {
	opacity: 0.95;
	color: var(--color-text-link, #4fabe9);
	border-color: var(--color-text-link, #4fabe9);
	outline: none;
}
.gm-info-glyph {
	display: block;
	line-height: 1;
	transform: translateY(-0.25px);
}
.gm-account-filter-bar {
	display: flex;
	align-items: center;
	flex-wrap: wrap;
	gap: 8px;
	margin: 12px 20px 10px;
}
@media (min-width: 1024px) {
	.gm-account-filter-bar {
		margin: 12px 0 10px;
	}
}
.gm-account-filter-label {
	font-size: 0.78rem;
	font-weight: 600;
	opacity: 0.68;
	display: inline-flex;
	align-items: center;
	gap: 5px;
}
.gm-bell-pref-form {
	margin: 0 0 0 auto;
	display: inline-flex;
	align-items: center;
	gap: 6px;
}
.gm-bell-pref-select {
	width: auto;
	min-width: 124px;
	height: 30px;
	padding: 2px 28px 2px 10px;
	font-size: 0.8rem;
	border-radius: 6px;
}
.gm-account-filter {
	position: relative;
	display: inline-flex;
	align-items: center;
	gap: 4px;
	max-width: 100%;
}
.gm-account-filter-btn {
	display: inline-flex;
	align-items: center;
	gap: 7px;
	padding: 5px 10px;
	border-radius: var(--border-radius-base, 4px);
	border: 1px solid rgba(128, 128, 128, 0.34);
	background: transparent;
	color: inherit;
	font-size: 0.8rem;
	font-weight: 600;
	line-height: 1.3;
	cursor: pointer;
	max-width: 320px;
	transition: background-color 0.15s ease, border-color 0.15s ease, color 0.15s ease;
}
.gm-account-filter-btn:hover,
.gm-account-filter-btn:focus-visible,
.gm-account-filter-btn[aria-expanded="true"] {
	border-color: var(--color-text-link, #4fabe9);
	color: var(--color-text-link, #4fabe9);
	outline: none;
}
.gm-account-filter-btn.is-filtered {
	background: rgba(79, 171, 233, 0.12);
	border-color: var(--color-text-link, #4fabe9);
	color: var(--color-text-link, #4fabe9);
}
#gm-account-filter-text {
	overflow: hidden;
	text-overflow: ellipsis;
	white-space: nowrap;
}
.gm-account-filter-caret {
	font-size: 0.7rem;
	opacity: 0.75;
}
.gm-account-filter-clear {
	display: inline-flex;
	align-items: center;
	justify-content: center;
	width: 24px;
	height: 24px;
	padding: 0;
	border-radius: 999px;
	border: 1px solid rgba(128, 128, 128, 0.30);
	background: transparent;
	color: inherit;
	font-size: 0.72rem;
	cursor: pointer;
	opacity: 0.78;
}
.gm-account-filter-clear:hover,
.gm-account-filter-clear:focus-visible {
	opacity: 1;
	border-color: var(--color-text-link, #4fabe9);
	color: var(--color-text-link, #4fabe9);
	outline: none;
}
.gm-account-filter-clear[hidden],
.gm-account-filter-menu[hidden],
.gm-account-filter-empty[hidden],
.gm-account-option[hidden] {
	display: none !important;
}
.gm-account-filter-menu {
	position: absolute;
	top: calc(100% + 4px);
	left: 0;
	z-index: 60;
	width: 280px;
	max-width: calc(100vw - 32px);
	border-radius: var(--border-radius-base, 4px);
	border: 1px solid #cccccc;
	background: #ffffff;
	color: #353535;
	box-shadow: 0 8px 24px rgba(0, 0, 0, 0.16);
	overflow: hidden;
}
.gm-theme-dark .gm-account-filter-menu {
	background: #2c2c2c;
	color: #e8e8e8;
	border-color: #555;
	box-shadow: 0 8px 24px rgba(0, 0, 0, 0.45);
}
.gm-account-filter-search-wrap {
	padding: 8px;
	border-bottom: 1px solid rgba(128, 128, 128, 0.22);
}
.gm-account-filter-search-wrap .form-control {
	width: 100%;
	padding: 5px 8px;
	font-size: 0.8rem;
}
.gm-account-filter-options {
	max-height: 260px;
	overflow-y: auto;
	padding: 4px;
}
.gm-account-option {
	width: 100%;
	display: flex;
	align-items: center;
	justify-content: space-between;
	gap: 8px;
	padding: 6px 8px;
	border: 0;
	border-radius: var(--border-radius-base, 4px);
	background: transparent;
	color: inherit;
	font-size: 0.8rem;
	font-weight: 500;
	text-align: left;
	cursor: pointer;
}
.gm-account-option:hover,
.gm-account-option:focus-visible,
.gm-account-option.is-focused {
	background: rgba(79, 171, 233, 0.12);
	color: var(--color-text-link, #4fabe9);
	outline: none;
}
.gm-account-option.is-active {
	background: rgba(79, 171, 233, 0.18);
	color: var(--color-text-link, #4fabe9);
	font-weight: 600;
}
.gm-account-option-name {
	overflow: hidden;
	text-overflow: ellipsis;
	white-space: nowrap;
}
.gm-account-filter-empty {
	padding: 10px 8px;
	text-align: center;
	font-size: 0.78rem;
}
.gm-account-pill-count {
	flex: none;
	font-size: 0.72rem;
	font-weight: 600;
	opacity: 0.78;
	padding: 0 6px;
	border-radius: 999px;
	background: rgba(128, 128, 128, 0.16);
}
.gm-account-option.is-active .gm-account-pill-count,
.gm-account-filter-btn.is-filtered .gm-account-pill-count {
	background: rgba(79, 171, 233, 0.22);
	opacity: 1;
}
.gm-mirror-row.gm-row-hidden {
	display: none !important;
}
.gm-profile-select {
	flex: 0 0 auto;
	min-width: 155px;
	max-width: 220px;
}
.gm-conn-card {
	margin-bottom: 10px;
}
.gm-conn-head {
	display: flex;
	justify-content: space-between;
	align-items: center;
	gap: 10px;
	flex-wrap: wrap;
}
.gm-uq-row {
	display: grid;
	grid-template-columns: minmax(140px, 1.4fr) minmax(90px, 1fr) minmax(90px, 1fr) auto;
	gap: 8px;
	align-items: center;
	margin-bottom: 8px;
}
@media (max-width: 640px) {
	.gm-uq-row {
		grid-template-columns: 1fr;
	}
}
.gm-info-pop {
	position: fixed;
	z-index: 9999;
	max-width: 280px;
	padding: 9px 12px;
	font-size: 0.78rem;
	font-weight: 400;
	line-height: 1.45;
	border-radius: var(--border-radius-base, 4px);
	box-shadow: 0 6px 22px rgba(0, 0, 0, 0.35);
	border: 1px solid #555;
	background: #2c2c2c;
	color: #e8e8e8;
	display: none;
	text-align: left;
	pointer-events: auto;
}
.gm-info-pop.gm-theme-light {
	background: #ffffff;
	color: #353535;
	border-color: #cccccc;
	box-shadow: 0 6px 20px rgba(0, 0, 0, 0.16);
}
.gm-cron-panel {
	margin-top: -2px;
	margin-bottom: 12px;
	padding: 10px 12px;
	border: 1px solid rgba(128, 128, 128, 0.28);
	border-radius: var(--border-radius-base, 4px);
	background: rgba(128, 128, 128, 0.06);
}
.gm-cron-grid {
	display: grid;
	grid-template-columns: repeat(5, minmax(0, 1fr));
	gap: 6px;
}
.gm-cron-col label {
	display: block;
	font-size: 0.72rem;
	margin-bottom: 3px;
	opacity: 0.85;
}
.gm-cron-col .form-control {
	padding: 5px 6px;
	text-align: center;
	font-family: var(--font-family-monospace, monospace);
	font-size: 0.8rem;
}
.gm-adv-collapse > summary {
	font-size: 0.8rem;
	opacity: 0.78;
	cursor: pointer;
	user-select: none;
	display: inline-flex;
	align-items: center;
	gap: 6px;
}
.gm-adv-collapse > summary:hover {
	opacity: 1;
	color: var(--color-text-link, #4fabe9);
}
</style>

<!-- Begin toolbar -->
<div class="toolbar">
	<div class="toolbar-inner">
		<div class="toolbar-buttons">
			<a class="button button-secondary button-back js-button-back" href="/list/backup/">
				<i class="fas fa-arrow-left icon-blue"></i><?= tohtml(_("Back")) ?>
			</a>
			<?php if ($gm_can_add) { ?>
				<button type="button" class="button button-secondary js-button-create" id="gm-btn-add">
					<i class="fas fa-circle-plus icon-green"></i><?= tohtml(_("Add Mirror")) ?>
				</button>
				<button type="button" class="button button-secondary" id="gm-btn-vault" title="<?= tohtml(_("Keys & Encrypted Vault")) ?>">
					<i class="fas fa-key icon-purple"></i><?= tohtml(_("Vault")) ?>
				</button>
			<?php } ?>
			<?php if (!$gm_read_only) { ?>
				<button type="button" class="button button-secondary" id="gm-btn-logs">
					<i class="fas fa-binoculars icon-orange"></i><?= tohtml(_("Logs")) ?>
				</button>
			<?php } ?>
			<?php if ($gm_is_admin && !$gm_read_only) { ?>
				<button type="button" class="button button-secondary" id="gm-btn-settings">
					<i class="fas fa-gear icon-maroon"></i><?= tohtml(_("Configure")) ?>
				</button>
			<?php } ?>
		</div>
		<div class="toolbar-right">
			<div class="toolbar-sorting">
				<button class="toolbar-sorting-toggle js-toggle-sorting-menu" type="button" title="<?= tohtml(_("Sort items")) ?>">
					<?= tohtml(_("Sort by")) ?>:
					<span class="u-text-bold">
						<?= tohtml(_("User")) ?> <i class="fas fa-arrow-down-a-z"></i>
					</span>
				</button>
				<ul class="toolbar-sorting-menu js-sorting-menu u-hidden">
					<li data-entity="sort-user">
						<span class="name active"><?= tohtml(_("User")) ?> <i class="fas fa-arrow-down-a-z"></i></span><span class="up"><i class="fas fa-arrow-up-a-z"></i></span>
					</li>
					<li data-entity="sort-name">
						<span class="name"><?= tohtml(_("Repository")) ?> <i class="fas fa-arrow-down-a-z"></i></span><span class="up"><i class="fas fa-arrow-up-a-z"></i></span>
					</li>
					<li data-entity="sort-date" data-sort-as-int="1">
						<span class="name"><?= tohtml(_("Last Pull")) ?> <i class="fas fa-arrow-down-a-z"></i></span><span class="up"><i class="fas fa-arrow-up-a-z"></i></span>
					</li>
					<li data-entity="sort-disk" data-sort-as-int="1">
						<span class="name"><?= tohtml(_("Size")) ?> <i class="fas fa-arrow-down-a-z"></i></span><span class="up"><i class="fas fa-arrow-up-a-z"></i></span>
					</li>
					<li data-entity="sort-status">
						<span class="name"><?= tohtml(_("Status")) ?> <i class="fas fa-arrow-down-a-z"></i></span><span class="up"><i class="fas fa-arrow-up-a-z"></i></span>
					</li>
				</ul>
				<?php if ($gm_can_add) { ?>
					<form x-data x-bind="BulkEdit" id="gm-bulk-form" action="/list/backup/github/" method="post">
						<input type="hidden" name="token" value="<?= tohtml($gm_csrf) ?>">
						<input type="hidden" name="expected_actor" value="<?= tohtml($gm_actor) ?>">
						<input type="hidden" name="expected_is_admin" value="<?= tohtml($gm_expected_is_admin) ?>">
						<select class="form-select" id="gm-bulk-action" name="action">
							<option value=""><?= tohtml(_("Apply to selected")) ?></option>
							<option value="bulk_sync"><?= tohtml(_("Sync")) ?></option>
							<option value="sync_all"><?= tohtml($gm_is_admin ? _("Sync All") : _("Sync Mine")) ?></option>
							<option value="audit"><?= tohtml(_("Audit Drift")) ?></option>
							<option value="bulk_delete"><?= tohtml(_("Delete")) ?></option>
						</select>
						<button type="submit" class="toolbar-input-submit" title="<?= tohtml(_("Apply to selected")) ?>">
							<i class="fas fa-arrow-right"></i>
						</button>
					</form>
				<?php } ?>
			</div>
			<div class="toolbar-search">
				<form action="/list/backup/github/" method="get">
					<input type="hidden" name="token" value="<?= tohtml($gm_csrf) ?>">
					<?php if ($gm_is_admin) { ?>
						<input type="hidden" name="account" id="gm-search-account" value="<?= tohtml($gm_selected_account) ?>">
					<?php } ?>
					<input type="search" class="form-control js-search-input" name="q" value="<?= tohtml((string) ($_GET["q"] ?? "")) ?>" title="<?= tohtml(_("Search")) ?>">
					<button type="submit" class="toolbar-input-submit" title="<?= tohtml(_("Search")) ?>">
						<i class="fas fa-magnifying-glass"></i>
					</button>
				</form>
			</div>
		</div>
	</div>
</div>
<!-- End toolbar -->

<div class="container <?= tohtml($gm_theme_class) ?>" id="gm-page-container">
	<h1 class="u-text-center u-hide-desktop u-mt20 u-pr30 u-mb20 u-pl30"><?= tohtml(_("GitHub Mirrors")) ?></h1>

	<?php if ($gm_ok_msg !== "") { ?>
		<div class="gm-banner gm-banner-success" role="status">
			<i class="fas fa-circle-check gm-banner-icon" aria-hidden="true"></i>
			<div class="gm-banner-text"><?= tohtml($gm_ok_msg) ?></div>
			<button type="button" class="gm-banner-dismiss" aria-label="<?= tohtml(_("Dismiss")) ?>" title="<?= tohtml(_("Dismiss")) ?>">
				<i class="fas fa-xmark" aria-hidden="true"></i>
			</button>
		</div>
	<?php } ?>

	<?php if ($gm_error_msg !== "") { ?>
		<div class="gm-banner gm-banner-danger" role="alert">
			<i class="fas fa-circle-exclamation gm-banner-icon" aria-hidden="true"></i>
			<div class="gm-banner-text"><?= tohtml($gm_error_msg) ?></div>
			<button type="button" class="gm-banner-dismiss" aria-label="<?= tohtml(_("Dismiss")) ?>" title="<?= tohtml(_("Dismiss")) ?>">
				<i class="fas fa-xmark" aria-hidden="true"></i>
			</button>
		</div>
	<?php } ?>

	<?php if ($gm_read_only) { ?>
		<div class="gm-banner gm-banner-info" role="alert">
			<i class="fas fa-lock gm-banner-icon" aria-hidden="true"></i>
			<div class="gm-banner-text"><?= tohtml(_("This session is in read-only mode. Mirror modifications, vault changes, and downloads are disabled.")) ?></div>
		</div>
	<?php } elseif (!$gm_is_admin && !$gm_allow_user) { ?>
		<div class="gm-banner gm-banner-info" role="alert">
			<i class="fas fa-lock gm-banner-icon" aria-hidden="true"></i>
			<div class="gm-banner-text"><?= tohtml(_("User self-service mirrors are currently disabled by the server administrator. Admin-managed mirrors on your account remain visible in read-only mode.")) ?></div>
		</div>
	<?php } ?>

	<?php if ($gm_is_admin && !$gm_read_only && !empty($gm_vault_active["legacy_plaintext"])) { ?>
		<div class="gm-banner gm-banner-warning" role="alert">
			<i class="fas fa-shield-halved gm-banner-icon" aria-hidden="true"></i>
			<div class="gm-banner-text"><?= tohtml(_("Your Admin GitHub token is currently stored in a legacy plaintext file. Encrypt it into the AES-256 Credential Vault with one click.")) ?></div>
			<form class="gm-banner-actions" method="post" action="/list/backup/github/">
				<input type="hidden" name="token" value="<?= tohtml($gm_csrf) ?>">
				<input type="hidden" name="action" value="vault_migrate">
				<input type="hidden" name="expected_actor" value="<?= tohtml($gm_actor) ?>">
				<input type="hidden" name="expected_is_admin" value="<?= tohtml($gm_expected_is_admin) ?>">
				<button type="submit" class="button button-secondary"><i class="fas fa-lock icon-blue"></i><?= tohtml(_("Encrypt Token Now")) ?></button>
			</form>
		</div>
	<?php } ?>

	<?php
	$gm_show_account_filter = ($gm_is_admin && count($gm_account_counts) > 1);
	$gm_show_bell_pref = (!$gm_read_only && ($gm_is_admin || $gm_allow_user));
	if ($gm_show_account_filter || $gm_show_bell_pref) {
	?>
		<div class="gm-account-filter-bar" id="gm-account-filter-bar">
			<?php if ($gm_show_account_filter) {
				$gm_total_mirrors = count($gm_mirrors);
				$gm_active_acc_label = _("All accounts");
				$gm_active_acc_cnt = $gm_total_mirrors;
				if ($gm_selected_account !== "") {
					$gm_active_acc_label = $gm_selected_account;
					$gm_active_acc_cnt = 0;
					foreach ($gm_account_counts as $gm_acc_name => $gm_acc_cnt) {
						if (strcasecmp($gm_selected_account, $gm_acc_name) === 0) {
							$gm_active_acc_label = $gm_acc_name;
							$gm_active_acc_cnt = (int) $gm_acc_cnt;
							break;
						}
					}
				}
			?>
				<span class="gm-account-filter-label"><i class="fas fa-filter"></i><?= tohtml(_("Account")) ?>:</span>
				<div class="gm-account-filter" id="gm-account-filter">
					<button type="button" class="gm-account-filter-btn <?= $gm_selected_account !== "" ? "is-filtered" : "" ?>" id="gm-account-filter-btn" aria-haspopup="listbox" aria-expanded="false" aria-controls="gm-account-filter-menu">
						<span id="gm-account-filter-text"><?= tohtml($gm_active_acc_label) ?></span>
						<span class="gm-account-pill-count" id="gm-account-filter-count"><?= tohtml((string) $gm_active_acc_cnt) ?></span>
						<i class="fas fa-chevron-down gm-account-filter-caret" aria-hidden="true"></i>
					</button>
					<button type="button" class="gm-account-filter-clear" id="gm-account-filter-clear" title="<?= tohtml(_("Clear account filter")) ?>" aria-label="<?= tohtml(_("Clear account filter")) ?>" <?= $gm_selected_account === "" ? "hidden" : "" ?>>
						<i class="fas fa-xmark" aria-hidden="true"></i>
					</button>
					<div class="gm-account-filter-menu" id="gm-account-filter-menu" hidden>
						<div class="gm-account-filter-search-wrap">
							<input type="search" class="form-control" id="gm-account-filter-search" placeholder="<?= tohtml(_("Search account...")) ?>" autocomplete="off" aria-label="<?= tohtml(_("Search account")) ?>">
						</div>
						<div class="gm-account-filter-options" id="gm-account-filter-options" role="listbox" aria-label="<?= tohtml(_("Filter by account")) ?>">
							<button type="button" class="gm-account-option <?= $gm_selected_account === "" ? "is-active" : "" ?>" role="option" data-account="" data-account-label="" data-count="<?= tohtml((string) $gm_total_mirrors) ?>" aria-selected="<?= $gm_selected_account === "" ? "true" : "false" ?>">
								<span class="gm-account-option-name"><?= tohtml(_("All accounts")) ?></span>
								<span class="gm-account-pill-count"><?= tohtml((string) $gm_total_mirrors) ?></span>
							</button>
							<?php foreach ($gm_account_counts as $gm_acc_name => $gm_acc_cnt) {
								$gm_acc_active = (strcasecmp($gm_selected_account, $gm_acc_name) === 0);
							?>
								<button type="button" class="gm-account-option <?= $gm_acc_active ? "is-active" : "" ?>" role="option" data-account="<?= tohtml(strtolower($gm_acc_name)) ?>" data-account-label="<?= tohtml($gm_acc_name) ?>" data-count="<?= tohtml((string) $gm_acc_cnt) ?>" aria-selected="<?= $gm_acc_active ? "true" : "false" ?>">
									<span class="gm-account-option-name"><?= tohtml($gm_acc_name) ?></span>
									<span class="gm-account-pill-count"><?= tohtml((string) $gm_acc_cnt) ?></span>
								</button>
							<?php } ?>
						</div>
						<div class="gm-account-filter-empty hint" id="gm-account-filter-empty" hidden><?= tohtml(_("No matching accounts")) ?></div>
					</div>
				</div>
			<?php } ?>
			<?php if ($gm_show_bell_pref) {
				$gm_cur_bell = (string) ($gm_payload["user_prefs"]["panel_bell"] ?? "all");
			?>
				<form class="gm-bell-pref-form" method="post" action="/list/backup/github/">
					<input type="hidden" name="token" value="<?= tohtml($gm_csrf) ?>">
					<input type="hidden" name="action" value="prefs_set">
					<input type="hidden" name="expected_actor" value="<?= tohtml($gm_actor) ?>">
					<input type="hidden" name="expected_is_admin" value="<?= tohtml($gm_expected_is_admin) ?>">
					<span class="gm-account-filter-label" aria-hidden="true"><i class="fas fa-bell"></i></span>
					<select class="form-select gm-bell-pref-select" id="gm-pref-panel-bell" name="panel_bell" aria-label="<?= tohtml(_("Panel bell notifications")) ?>" title="<?= tohtml(_("Panel bell notifications for manual syncs only (emails and scheduled alerts unaffected)")) ?>" onchange="this.form.submit()">
						<option value="all" <?= $gm_cur_bell === "all" ? "selected" : "" ?>><?= tohtml(_("Bell: All")) ?></option>
						<option value="errors" <?= $gm_cur_bell === "errors" ? "selected" : "" ?>><?= tohtml(_("Bell: Errors")) ?></option>
						<option value="off" <?= $gm_cur_bell === "off" ? "selected" : "" ?>><?= tohtml(_("Bell: Off (Manual)")) ?></option>
					</select>
				</form>
			<?php } ?>
		</div>
	<?php } ?>

	<div class="units-table js-units-container" id="gm-mirrors-table">
		<div class="units-table-header">
			<div class="units-table-cell">
				<input type="checkbox" class="js-toggle-all-checkbox" title="<?= tohtml(_("Select all")) ?>" <?= $gm_read_only ? "disabled" : "" ?>>
			</div>
			<div class="units-table-cell"><?= tohtml(_("Repository")) ?></div>
			<div class="units-table-cell"></div>
			<div class="units-table-cell u-text-center"><span class="gm-th-label"><?= tohtml(_("Account")) ?><?= gm_info_btn(_("Target HestiaCP user storing the private mirror under /home/<user>/. Shield = admin-managed (read-only to users); Person = user-managed.")) ?></span></div>
			<div class="units-table-cell u-text-center"><span class="gm-th-label"><?= tohtml(_("Last Pull")) ?></span></div>
			<div class="units-table-cell u-text-center"><span class="gm-th-label"><?= tohtml(_("Schedule")) ?><?= gm_info_btn(_("Sync frequency for this mirror: uses global Default Schedule unless overridden with a preset, Manual on-demand, or Custom cron expression.")) ?></span></div>
			<div class="units-table-cell u-text-center"><span class="gm-th-label"><?= tohtml(_("Size")) ?></span></div>
			<div class="units-table-cell u-text-center"><span class="gm-th-label"><?= tohtml(_("Status")) ?><?= gm_info_btn(_("OK = synced cleanly; Warning = GitHub API drift or PAT expiry alert; Error = git failure (triggers alert email); Syncing = running in background.")) ?></span></div>
		</div>

		<?php
		$i = 0;
		$gm_visible_count = 0;
		foreach ($gm_mirrors as $m) {
			$i++;
			$gm_row_hidden = ($gm_selected_account !== "" && strcasecmp((string) ($m["user"] ?? ""), $gm_selected_account) !== 0);
			if (!$gm_row_hidden) {
				$gm_visible_count++;
			}
			$st = (string) ($m["status"] ?? "PENDING");
			$is_admin_managed = (($m["managed_by"] ?? "admin") === "admin");
			$can_edit = !$gm_read_only && !empty($m["can_edit"]);
			$can_delete = !$gm_read_only && !empty($m["can_delete"]);
			$can_sync = !$gm_read_only && !empty($m["can_sync"]);
			$cb_disabled = ($gm_read_only || ($is_admin_managed && !$gm_is_admin)) ? "disabled" : "";
			$size_parts = gm_fmt_bytes_parts($m["disk_bytes"] ?? 0);
			$last_pull_str = gm_fmt_short_date($m["last_run_at"] ?? "");
			$last_pull_title = trim(implode(" ", array_filter([
				(string) ($m["last_commit_sha"] ?? ""),
				(string) ($m["last_commit_msg"] ?? ""),
			])));
			$ret_mode = (string) ($m["retention_mode"] ?? "overwrite");

			if ($st === "OK") {
				$st_icon = "fa-circle-check icon-green";
				$st_title = _("OK");
			} elseif ($st === "WARNING") {
				$st_icon = "fa-triangle-exclamation icon-orange";
				$st_title = _("Warning");
			} elseif ($st === "ERROR") {
				$st_icon = "fa-circle-xmark icon-red";
				$st_title = _("Error");
			} elseif ($st === "SYNCING") {
				$st_icon = "fa-arrows-rotate fa-spin icon-blue gm-is-syncing";
				$st_title = _("Syncing...");
			} else {
				$st_icon = "fa-clock icon-dim";
				$st_title = _("Pending");
			}
		?>
			<div class="units-table-row js-unit gm-mirror-row<?= $gm_row_hidden ? " gm-row-hidden" : "" ?>"
				data-id="<?= tohtml((string) $m["id"]) ?>"
				data-sort-user="<?= tohtml(strtolower((string) $m["user"])) ?>"
				data-sort-name="<?= tohtml(strtolower((string) ($m["slug"] ?: $m["repo_url"]))) ?>"
				data-sort-date="<?= tohtml((string) ($m["last_run_epoch"] ?? 0)) ?>"
				data-sort-disk="<?= tohtml((string) ($m["disk_bytes"] ?? 0)) ?>"
				data-sort-status="<?= tohtml(strtolower($st)) ?>"
				data-json="<?= tohtml(json_encode($m, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?: "{}") ?>">
				<div class="units-table-cell">
					<div>
						<input id="check<?= tohtml((string) $i) ?>" class="js-unit-checkbox" type="checkbox" title="<?= tohtml(_("Select")) ?>" name="mirror[]" value="<?= tohtml((string) $m["id"]) ?>" <?= $cb_disabled ?>>
						<label for="check<?= tohtml((string) $i) ?>" class="u-hide-desktop"><?= tohtml(_("Select")) ?></label>
					</div>
				</div>
				<div class="units-table-cell units-table-heading-cell u-text-bold">
					<span class="u-hide-desktop"><?= tohtml(_("Repository")) ?>:</span>
					<?php if ($can_edit) { ?>
						<a href="#edit" class="gm-btn-row-edit" title="<?= tohtml(_("Edit")) ?>">
							<?= tohtml((string) ($m["slug"] ?: $m["repo_url"])) ?>
						</a>
					<?php } elseif (!$gm_read_only) { ?>
						<a href="#logs" class="gm-btn-row-logs" data-id="<?= tohtml((string) $m["id"]) ?>" title="<?= tohtml(_("Logs")) ?>">
							<?= tohtml((string) ($m["slug"] ?: $m["repo_url"])) ?>
						</a>
					<?php } else { ?>
						<?= tohtml((string) ($m["slug"] ?: $m["repo_url"])) ?>
					<?php } ?>
					<span class="hint gm-repo-meta">
						<i class="fas fa-code-branch icon-dim"></i> <?= tohtml((string) ($m["branch"] ?? "main")) ?>
						&middot; <?= tohtml((string) $m["dest_path"] . ($ret_mode === "overwrite" ? ".zip" : "_*.zip")) ?>
						<?php if (count($gm_vault_profiles) > 1 || (!empty($m["github_profile"]) && $m["github_profile"] !== "default")) { ?>
							&middot; <i class="fas fa-key icon-dim"></i> <?= tohtml((string) (($m["github_profile_label"] ?? "") ?: ($m["github_profile"] ?? "default"))) ?>
						<?php } ?>
						<?php if ($ret_mode !== "overwrite") { ?>
							&middot; <?= tohtml($ret_mode) ?>
						<?php } ?>
					</span>
					<?php if (!empty($m["last_error"])) { ?>
						<span class="inline-alert inline-alert-danger">
							<i class="fas fa-circle-xmark"></i>
							<span><?= tohtml((string) $m["last_error"]) ?></span>
						</span>
					<?php } ?>
					<?php if (!empty($m["warnings"]) && is_array($m["warnings"])) { ?>
						<?php foreach ($m["warnings"] as $wmsg) { ?>
							<span class="inline-alert inline-alert-warning">
								<i class="fas fa-triangle-exclamation"></i>
								<span><?= tohtml((string) $wmsg) ?></span>
							</span>
						<?php } ?>
					<?php } ?>
				</div>
				<div class="units-table-cell">
					<ul class="units-table-row-actions">
						<?php if ($can_sync) { ?>
							<li class="units-table-row-action">
								<form method="post" action="/list/backup/github/" style="display:inline;">
									<input type="hidden" name="token" value="<?= tohtml($gm_csrf) ?>">
									<input type="hidden" name="action" value="sync">
									<input type="hidden" name="expected_actor" value="<?= tohtml($gm_actor) ?>">
									<input type="hidden" name="expected_is_admin" value="<?= tohtml($gm_expected_is_admin) ?>">
									<input type="hidden" name="mirror_id" value="<?= tohtml((string) $m["id"]) ?>">
									<button type="submit" class="units-table-row-action-link gm-row-btn" title="<?= tohtml(_("Sync Now")) ?>">
										<i class="fas fa-arrows-rotate icon-blue"></i>
										<span class="u-hide-desktop"><?= tohtml(_("Sync Now")) ?></span>
									</button>
								</form>
							</li>
						<?php } ?>
						<?php if (!$gm_read_only) { ?>
							<li class="units-table-row-action">
								<a class="units-table-row-action-link" href="/list/backup/github/?<?= tohtml(http_build_query(["ajax" => "download", "id" => (string) $m["id"], "token" => $gm_csrf, "expected_actor" => $gm_actor, "expected_is_admin" => $gm_expected_is_admin])) ?>" title="<?= tohtml(_("Download .zip")) ?>">
									<i class="fas fa-file-arrow-down icon-lightblue"></i>
									<span class="u-hide-desktop"><?= tohtml(_("Download")) ?></span>
								</a>
							</li>
							<li class="units-table-row-action">
								<button type="button" class="units-table-row-action-link gm-row-btn gm-btn-row-logs" data-id="<?= tohtml((string) $m["id"]) ?>" title="<?= tohtml(_("Logs")) ?>">
									<i class="fas fa-binoculars icon-lightblue"></i>
									<span class="u-hide-desktop"><?= tohtml(_("Logs")) ?></span>
								</button>
							</li>
						<?php } ?>
						<?php if ($can_edit) { ?>
							<li class="units-table-row-action shortcut-enter">
								<button type="button" class="units-table-row-action-link gm-row-btn gm-btn-row-edit" title="<?= tohtml(_("Edit")) ?>">
									<i class="fas fa-pencil icon-orange"></i>
									<span class="u-hide-desktop"><?= tohtml(_("Edit")) ?></span>
								</button>
							</li>
						<?php } ?>
						<?php if ($can_delete) { ?>
							<li class="units-table-row-action shortcut-delete">
								<button type="button" class="units-table-row-action-link gm-row-btn gm-btn-row-del" title="<?= tohtml(_("Delete")) ?>">
									<i class="fas fa-trash icon-red"></i>
									<span class="u-hide-desktop"><?= tohtml(_("Delete")) ?></span>
								</button>
							</li>
						<?php } elseif ($is_admin_managed && !$gm_is_admin) { ?>
							<li class="units-table-row-action" title="<?= tohtml(_("Managed by server administrator (read-only)")) ?>">
								<span class="units-table-row-action-link">
									<i class="fas fa-lock icon-dim"></i>
								</span>
							</li>
						<?php } ?>
					</ul>
				</div>
				<div class="units-table-cell u-text-center-desktop u-text-no-wrap">
					<span class="u-hide-desktop u-text-bold"><?= tohtml(_("Account")) ?>:</span>
					<?php if ($is_admin_managed) { ?>
						<i class="fas fa-shield-halved icon-blue" title="<?= tohtml(_("Admin managed")) ?>"></i>
					<?php } else { ?>
						<i class="fas fa-user icon-green" title="<?= tohtml(_("User managed")) ?>"></i>
					<?php } ?>
					<span class="u-text-bold"><?= tohtml((string) $m["user"]) ?></span>
				</div>
				<div class="units-table-cell u-text-center-desktop u-text-no-wrap" title="<?= tohtml($last_pull_title) ?>">
					<span class="u-hide-desktop u-text-bold"><?= tohtml(_("Last Pull")) ?>:</span>
					<?php if ($last_pull_str !== "") { ?>
						<span class="u-text-bold"><?= tohtml($last_pull_str) ?></span>
					<?php } else { ?>
						<span class="hint"><?= tohtml(_("Pending")) ?></span>
					<?php } ?>
				</div>
				<div class="units-table-cell u-text-center-desktop u-text-no-wrap">
					<span class="u-hide-desktop u-text-bold"><?= tohtml(_("Schedule")) ?>:</span>
					<span class="u-text-bold"><?= tohtml(gm_fmt_schedule($m["effective_schedule"] ?? "daily")) ?></span>
				</div>
				<div class="units-table-cell u-text-center-desktop u-text-no-wrap">
					<span class="u-hide-desktop u-text-bold"><?= tohtml(_("Size")) ?>:</span>
					<span class="u-text-bold"><?= tohtml($size_parts["val"]) ?></span>
					<span class="u-text-small"><?= tohtml($size_parts["unit"]) ?></span>
				</div>
				<div class="units-table-cell u-text-center-desktop">
					<span class="u-hide-desktop u-text-bold"><?= tohtml(_("Status")) ?>:</span>
					<i class="fas <?= tohtml($st_icon) ?>" title="<?= tohtml($st_title) ?>"></i>
				</div>
			</div>
		<?php } ?>
	</div>

	<div class="units-table-footer">
		<p id="gm-table-footer-count">
			<?php printf(ngettext("%d mirror", "%d mirrors", $gm_visible_count), $gm_visible_count); ?>
			<?php if ($gm_selected_account !== "") { ?>
				(<?= tohtml($gm_selected_account) ?>)
			<?php } ?>
		</p>
	</div>
</div>

<!-- Add / Edit Repository Modal -->
<?php if ($gm_can_add) { ?>
<dialog class="modal gm-modal" id="gm-modal-mirror">
	<form class="gm-modal-frame" method="post" action="/list/backup/github/" id="gm-form-mirror">
		<input type="hidden" name="token" value="<?= tohtml($gm_csrf) ?>">
		<input type="hidden" name="action" id="gm-form-action" value="add">
		<input type="hidden" name="expected_actor" value="<?= tohtml($gm_actor) ?>">
		<input type="hidden" name="expected_is_admin" value="<?= tohtml($gm_expected_is_admin) ?>">
		<input type="hidden" name="mirror_id" id="gm-form-mirror-id" value="">
		<input type="hidden" name="repo_id" id="gm-input-repo-id" value="">

		<div class="gm-modal-head">
			<h2 class="modal-title" id="gm-modal-title"><?= tohtml(_("Add GitHub Mirror")) ?></h2>
			<button type="button" class="button button-secondary button-circle gm-close-dialog" data-dialog="gm-modal-mirror" title="<?= tohtml(_("Close")) ?>">
				<i class="fas fa-xmark"></i>
			</button>
		</div>

		<div class="gm-modal-body">
			<div id="gm-picker-section" class="gm-field">
				<div class="tabs-items u-mb10" role="tablist">
					<button type="button" class="tabs-item" id="gm-tab-picker" role="tab" aria-selected="true">
						<i class="fas fa-code-branch icon-blue"></i> <?= tohtml(_("Pick from GitHub")) ?>
					</button>
					<button type="button" class="tabs-item" id="gm-tab-manual" role="tab" aria-selected="false">
						<i class="fas fa-link icon-purple"></i> <?= tohtml(_("Manual URL")) ?>
					</button>
				</div>

				<div id="gm-picker-pane">
					<div style="display:flex; gap:8px; align-items:center; flex-wrap:wrap;">
						<select id="gm-picker-profile" class="form-select gm-profile-select" aria-label="<?= tohtml(_("Filter repositories by GitHub connection")) ?>">
							<option value="all"><?= tohtml(_("All GitHub accounts")) ?></option>
							<?php foreach ($gm_pat_profiles as $gp) {
								$gp_id = (string) ($gp["profile"] ?? "default");
								$gp_lbl = (string) (($gp["label"] ?? "") ?: (!empty($gp["github_login"]) ? "@" . $gp["github_login"] : ($gp_id === "default" ? _("Default") : $gp_id)));
							?>
								<option value="<?= tohtml($gp_id) ?>"><?= tohtml($gp_lbl . ($gp_id !== "default" ? " (" . $gp_id . ")" : "")) ?></option>
							<?php } ?>
						</select>
						<input type="search" id="gm-picker-search" class="form-control" style="flex:1; min-width:180px;" placeholder="<?= tohtml(_("Search GitHub repositories...")) ?>">
						<button type="button" class="button button-secondary" id="gm-picker-refresh">
							<i class="fas fa-arrows-rotate icon-blue"></i><?= tohtml(_("Refresh")) ?>
						</button>
					</div>
					<div style="display:flex; gap:16px; margin-top:8px; flex-wrap:wrap;">
						<div class="form-check">
							<input class="form-check-input" type="checkbox" id="gm-filter-hide-archived" checked>
							<label for="gm-filter-hide-archived"><?= tohtml(_("Hide archived")) ?></label>
						</div>
						<div class="form-check">
							<input class="form-check-input" type="checkbox" id="gm-filter-hide-forks" checked>
							<label for="gm-filter-hide-forks"><?= tohtml(_("Hide forks")) ?></label>
						</div>
						<div class="form-check">
							<input class="form-check-input" type="checkbox" id="gm-filter-unmirrored">
							<label for="gm-filter-unmirrored"><?= tohtml(_("Unmirrored only")) ?></label>
						</div>
					</div>
					<div class="gm-repo-picker-list" id="gm-picker-list">
						<div class="u-text-center gm-picker-state hint"><?= tohtml(_("Loading repositories...")) ?></div>
					</div>
				</div>
			</div>

			<div class="gm-grid-2">
				<div class="gm-field">
					<label class="form-label" for="gm-input-repo"><?= tohtml(_("Repository URL")) ?></label>
					<input type="text" class="form-control" id="gm-input-repo" name="repo_url" required placeholder="https://github.com/example-org/project.git">
				</div>
				<div class="gm-field">
					<label class="form-label" for="gm-input-branch"><?= tohtml(_("Branch / Tag")) ?></label>
					<input type="text" class="form-control" id="gm-input-branch" name="branch" value="main" required>
				</div>
			</div>

			<div class="gm-grid-2">
				<div class="gm-field">
					<label class="form-label" for="gm-input-user"><?= tohtml(_("Target HestiaCP User")) ?></label>
					<?php if ($gm_is_admin) { ?>
						<select class="form-select" id="gm-input-user" name="target_user">
							<?php foreach ($gm_users as $u) { ?>
								<option value="<?= tohtml((string) $u) ?>"><?= tohtml((string) $u) ?></option>
							<?php } ?>
						</select>
					<?php } else { ?>
						<input type="text" class="form-control" id="gm-input-user" name="target_user" value="<?= tohtml($gm_actor) ?>" readonly>
					<?php } ?>
				</div>

				<div class="gm-field">
					<label class="form-label" for="gm-input-schedule"><?= tohtml(_("Sync Schedule")) ?><?= gm_info_btn(_("Controls how often scheduled cron pulls this repository. Choose Default to follow global Settings, Manual to sync only on demand, or Custom cron (admin) for an exact 5-field schedule.")) ?></label>
					<select class="form-select" id="gm-input-schedule" name="schedule">
						<option value="inherit"><?= tohtml(_("Default (inherit)")) ?></option>
						<?php
						$sched_labels = [
							"daily" => _("Daily (once per day)"),
							"12h" => _("Every 12 hours"),
							"6h" => _("Every 6 hours"),
							"weekly" => _("Weekly"),
							"manual" => _("Manual only (no auto sync)"),
						];
						$sched_opts = $gm_is_admin ? array_keys($sched_labels) : ($gm_settings["user_allowed_schedules"] ?? ["daily", "weekly", "manual"]);
						foreach ($sched_opts as $so) {
						?>
							<option value="<?= tohtml((string) $so) ?>"><?= tohtml($sched_labels[$so] ?? (string) $so) ?></option>
						<?php } ?>
						<?php if ($gm_is_admin) { ?>
							<option value="custom"><?= tohtml(_("Custom cron...")) ?></option>
						<?php } ?>
					</select>
				</div>
			</div>

			<?php if ($gm_is_admin) { ?>
			<div class="gm-cron-panel" id="gm-mirror-cron-panel" style="display:none;">
				<div class="gm-cron-grid">
					<div class="gm-cron-col">
						<label for="gm-cron-min"><?= tohtml(_("Minute")) ?></label>
						<input type="text" class="form-control gm-cron-input" id="gm-cron-min" name="cron_min" value="30" maxlength="20">
					</div>
					<div class="gm-cron-col">
						<label for="gm-cron-hour"><?= tohtml(_("Hour")) ?></label>
						<input type="text" class="form-control gm-cron-input" id="gm-cron-hour" name="cron_hour" value="1" maxlength="20">
					</div>
					<div class="gm-cron-col">
						<label for="gm-cron-dom"><?= tohtml(_("Day")) ?></label>
						<input type="text" class="form-control gm-cron-input" id="gm-cron-dom" name="cron_dom" value="*" maxlength="20">
					</div>
					<div class="gm-cron-col">
						<label for="gm-cron-mon"><?= tohtml(_("Month")) ?></label>
						<input type="text" class="form-control gm-cron-input" id="gm-cron-mon" name="cron_mon" value="*" maxlength="20">
					</div>
					<div class="gm-cron-col">
						<label for="gm-cron-dow"><?= tohtml(_("Weekday")) ?></label>
						<input type="text" class="form-control gm-cron-input" id="gm-cron-dow" name="cron_dow" value="*" maxlength="20">
					</div>
				</div>
				<div class="hint gm-cron-hint"><?= tohtml(_("Standard 5-field cron (e.g. 30 1 * * * runs daily at 01:30, 0 */6 * * 1-5 weekdays every 6h).")) ?></div>
			</div>
			<?php } ?>

			<div class="gm-grid-2">
				<div class="gm-field">
					<label class="form-label" for="gm-input-dest-root"><?= tohtml(_("Destination Directory")) ?><?= gm_info_btn(_("Exclusive per-account directory (/home/<user>/git/<repo>.zip, mode 0600). Stored as a single inert ZIP archive outside web/ and PHP-FPM open_basedir with zero unpacked files on disk, while remaining included in HestiaCP/Restic user backups.")) ?></label>
					<input type="text" class="form-control" id="gm-input-dest-root" value="git/<folder>.zip" readonly tabindex="-1">
				</div>

				<div class="gm-field">
					<label class="form-label" for="gm-input-slug"><?= tohtml(_("Folder Name (slug)")) ?></label>
					<input type="text" class="form-control" id="gm-input-slug" name="dest_slug" required placeholder="my-repo">
				</div>
			</div>

			<div class="gm-field">
				<label class="form-label" for="gm-input-profile"><?= tohtml(_("GitHub Connection")) ?><?= gm_info_btn(_("Select which encrypted GitHub Vault connection authenticates pulls and drift checks for this repository.")) ?></label>
				<select class="form-select" id="gm-input-profile" name="profile">
					<?php
					$has_def_opt = false;
					foreach ($gm_vault_profiles as $gp) {
						$gp_id = (string) ($gp["profile"] ?? "default");
						if ($gp_id === "default") $has_def_opt = true;
						$gp_lbl = (string) (($gp["label"] ?? "") ?: (!empty($gp["github_login"]) ? "@" . $gp["github_login"] : ($gp_id === "default" ? _("Default connection") : $gp_id)));
					?>
						<option value="<?= tohtml($gp_id) ?>"><?= tohtml($gp_lbl . ($gp_id !== "default" ? " [" . $gp_id . "]" : "")) ?></option>
					<?php } ?>
					<?php if (!$has_def_opt) { ?>
						<option value="default"><?= tohtml(_("Default connection (or public HTTPS)")) ?></option>
					<?php } ?>
				</select>
			</div>

			<div class="gm-grid-2">
				<div class="gm-field">
					<label class="form-label" for="gm-input-ret"><?= tohtml(_("Retention Mode")) ?><?= gm_info_btn(_("overwrite keeps a single latest working mirror (ideal with Restic incremental backups); versioned keeps N timestamped snapshots locally; backup applies Daily/Weekly/Monthly rotation.")) ?></label>
					<select class="form-select" id="gm-input-ret" name="retention_mode">
						<option value="overwrite"><?= tohtml(_("overwrite (Recommended with Restic)")) ?></option>
						<option value="versioned"><?= tohtml(_("versioned (keep N snapshots)")) ?></option>
						<option value="backup"><?= tohtml(_("backup (Daily/Weekly/Monthly)")) ?></option>
					</select>
				</div>
				<div class="gm-field">
					<label class="form-label" for="gm-input-ret-count"><?= tohtml(_("Retention Count")) ?><?= gm_info_btn(_("Number of local snapshots to retain when Retention Mode is set to versioned. Ignored in overwrite mode.")) ?></label>
					<input type="number" class="form-control" id="gm-input-ret-count" name="retention_count" min="1" max="365" value="1">
				</div>
			</div>
		</div>

		<div class="modal-options">
			<button type="button" class="button button-secondary gm-close-dialog" data-dialog="gm-modal-mirror"><?= tohtml(_("Cancel")) ?></button>
			<button type="submit" class="button"><i class="fas fa-floppy-disk"></i><?= tohtml(_("Save")) ?></button>
		</div>
	</form>
</dialog>
<?php } ?>

<!-- Delete Confirm Modal -->
<?php if (!$gm_read_only) { ?>
<dialog class="modal gm-modal gm-modal-sm" id="gm-modal-delete">
	<form class="gm-modal-frame" method="post" action="/list/backup/github/">
		<input type="hidden" name="token" value="<?= tohtml($gm_csrf) ?>">
		<input type="hidden" name="action" id="gm-del-action" value="delete">
		<input type="hidden" name="expected_actor" value="<?= tohtml($gm_actor) ?>">
		<input type="hidden" name="expected_is_admin" value="<?= tohtml($gm_expected_is_admin) ?>">
		<input type="hidden" name="mirror_id" id="gm-del-id" value="">
		<div id="gm-del-bulk-ids"></div>

		<div class="gm-modal-head">
			<h2 class="modal-title"><?= tohtml(_("Delete Mirror")) ?></h2>
			<button type="button" class="button button-secondary button-circle gm-close-dialog" data-dialog="gm-modal-delete" title="<?= tohtml(_("Close")) ?>">
				<i class="fas fa-xmark"></i>
			</button>
		</div>

		<div class="gm-modal-body">
			<p id="gm-del-desc" class="u-mb10"></p>
			<div class="form-check">
				<input class="form-check-input" type="checkbox" id="gm-del-purge" name="purge_files" value="1" checked>
				<label for="gm-del-purge"><?= tohtml(_("Also delete local mirrored archive files from disk")) ?></label>
			</div>
			<p class="hint u-mt5"><?= tohtml(_("Uncheck only if you want to keep the existing .zip backup file(s) on disk.")) ?></p>
		</div>

		<div class="modal-options">
			<button type="button" class="button button-secondary gm-close-dialog" data-dialog="gm-modal-delete"><?= tohtml(_("Cancel")) ?></button>
			<button type="submit" class="button button-danger"><i class="fas fa-trash"></i><?= tohtml(_("Delete")) ?></button>
		</div>
	</form>
</dialog>
<?php } ?>

<!-- Keys & Encrypted Vault Modal -->
<?php if ($gm_can_add) { ?>
<dialog class="modal gm-modal" id="gm-modal-vault">
	<div class="gm-modal-frame">
		<div class="gm-modal-head">
			<h2 class="modal-title"><?= tohtml(_("Keys & Encrypted Credential Vault")) ?></h2>
			<button type="button" class="button button-secondary button-circle gm-close-dialog" data-dialog="gm-modal-vault" title="<?= tohtml(_("Close")) ?>">
				<i class="fas fa-xmark"></i>
			</button>
		</div>

		<div class="gm-modal-body">
			<div style="display:flex; justify-content:space-between; align-items:center; gap:10px; flex-wrap:wrap; margin-bottom:10px;">
				<p class="hint" style="margin:0; flex:1;"><?= tohtml(_("Tokens are encrypted at rest (AES-256-CBC + HMAC-SHA256) outside /home and never exposed to user backups or browser HTML.")) ?></p>
				<?php if (!$gm_is_admin) { ?>
					<span class="gm-tag"><?= tohtml(sprintf(_("%d / %d connections used"), count($gm_vault_profiles), $gm_max_user_accounts)) ?></span>
				<?php } ?>
			</div>

			<?php if (count($gm_vault_profiles) > 0) { ?>
				<?php foreach ($gm_vault_profiles as $vp) {
					$vp_id = (string) ($vp["profile"] ?? "default");
					$vp_lbl = (string) (($vp["label"] ?? "") ?: ($vp_id === "default" ? ($gm_is_admin ? _("Admin Default") : _("Default Connection")) : $vp_id));
					$vp_mirrors = (int) ($vp["mirror_count"] ?? 0);
					$vp_has_pat = !empty($vp["has_pat"]);
				?>
					<div class="panel gm-conn-card">
						<div class="gm-conn-head">
							<div>
								<strong><?= tohtml($vp_lbl) ?></strong>
								<span class="gm-tag"><?= tohtml($vp_id) ?></span>
								<?php if ($vp_has_pat) { ?>
									<span class="u-text-bold" style="color:var(--icon-color-green, #53ba55);">
										<i class="fas fa-circle-check icon-green"></i> <?= tohtml(_("Connected")) ?>
									</span>
								<?php } ?>
								<?php if (!empty($vp["encrypted"])) { ?>
									<span class="gm-tag gm-tag-ok"><i class="fas fa-lock"></i> <?= tohtml(_("AES-256")) ?></span>
								<?php } elseif (!empty($vp["legacy_plaintext"])) { ?>
									<span class="gm-tag"><i class="fas fa-triangle-exclamation icon-orange"></i> <?= tohtml(_("Legacy Plaintext")) ?></span>
								<?php } ?>
								<span class="gm-tag"><?= tohtml(sprintf(ngettext("%d mirror", "%d mirrors", $vp_mirrors), $vp_mirrors)) ?></span>
								<div class="hint gm-vault-meta">
									<?php if (!empty($vp["github_login"])) { ?>
										@<?= tohtml((string) $vp["github_login"]) ?>
									<?php } ?>
									<?php if (!empty($vp["expires_at"])) { ?>
										<?= !empty($vp["github_login"]) ? "&middot;" : "" ?> <?= tohtml(_("Expires: ") . (string) $vp["expires_at"]) ?>
									<?php } ?>
									<?php if (!empty($vp["has_ssh_key"])) { ?>
										&middot; <?= tohtml(_("SSH key attached")) ?>
									<?php } ?>
								</div>
							</div>
							<div style="display:flex; gap:8px; flex-wrap:wrap;">
								<?php if ($vp_has_pat) { ?>
									<form method="post" action="/list/backup/github/">
										<input type="hidden" name="token" value="<?= tohtml($gm_csrf) ?>">
										<input type="hidden" name="action" value="token_test">
										<input type="hidden" name="expected_actor" value="<?= tohtml($gm_actor) ?>">
										<input type="hidden" name="expected_is_admin" value="<?= tohtml($gm_expected_is_admin) ?>">
										<input type="hidden" name="scope" value="<?= tohtml($gm_expected_scope) ?>">
										<input type="hidden" name="expected_scope" value="<?= tohtml($gm_expected_scope) ?>">
										<input type="hidden" name="profile" value="<?= tohtml($vp_id) ?>">
										<button type="submit" class="button button-secondary"><i class="fas fa-plug icon-blue"></i><?= tohtml(_("Test")) ?></button>
									</form>
								<?php } ?>
								<button type="button" class="button button-secondary gm-btn-rotate-conn" data-profile="<?= tohtml($vp_id) ?>" data-label="<?= tohtml((string) ($vp["label"] ?? "")) ?>">
									<i class="fas fa-arrows-rotate icon-orange"></i><?= tohtml(_("Rotate")) ?>
								</button>
								<form method="post" action="/list/backup/github/">
									<input type="hidden" name="token" value="<?= tohtml($gm_csrf) ?>">
									<input type="hidden" name="action" value="token_clear">
									<input type="hidden" name="expected_actor" value="<?= tohtml($gm_actor) ?>">
									<input type="hidden" name="expected_is_admin" value="<?= tohtml($gm_expected_is_admin) ?>">
									<input type="hidden" name="scope" value="<?= tohtml($gm_expected_scope) ?>">
									<input type="hidden" name="expected_scope" value="<?= tohtml($gm_expected_scope) ?>">
									<input type="hidden" name="profile" value="<?= tohtml($vp_id) ?>">
									<input type="hidden" name="field" value="all">
									<button type="submit" class="button button-secondary button-danger" <?= $vp_mirrors > 0 ? 'disabled title="' . tohtml(_("Reassign or remove active mirrors using this connection first.")) . '"' : "" ?>><i class="fas fa-eraser icon-red"></i><?= tohtml(_("Remove")) ?></button>
								</form>
							</div>
						</div>
						<?php if ($gm_is_admin && $vp_id === "default" && !empty($vp["legacy_plaintext"])) { ?>
							<div class="u-mt10">
								<form method="post" action="/list/backup/github/">
									<input type="hidden" name="token" value="<?= tohtml($gm_csrf) ?>">
									<input type="hidden" name="action" value="vault_migrate">
									<input type="hidden" name="expected_actor" value="<?= tohtml($gm_actor) ?>">
									<input type="hidden" name="expected_is_admin" value="<?= tohtml($gm_expected_is_admin) ?>">
									<button type="submit" class="button"><i class="fas fa-lock"></i><?= tohtml(_("Encrypt Legacy Token Now")) ?></button>
								</form>
							</div>
						<?php } ?>
					</div>
				<?php } ?>
				<div class="u-mb10">
					<?php if ($gm_user_at_account_limit) { ?>
						<span class="hint"><?= tohtml(sprintf(_("GitHub connection limit reached (%d / %d). Ask the administrator to increase your quota or rotate an existing connection."), count($gm_vault_profiles), $gm_max_user_accounts)) ?></span>
					<?php } else { ?>
						<button type="button" class="button button-secondary" id="gm-btn-add-conn">
							<i class="fas fa-circle-plus icon-green"></i><?= tohtml(_("Add GitHub Connection")) ?>
						</button>
					<?php } ?>
				</div>
			<?php } else { ?>
				<div class="panel u-mb10">
					<span class="hint"><?= tohtml(_("No GitHub PAT configured yet (public repositories only).")) ?></span>
				</div>
			<?php } ?>

			<div id="gm-pat-form-wrap" class="panel u-mb10" style="display:<?= $gm_pat_configured ? "none" : "block" ?>;">
				<form method="post" action="/list/backup/github/" id="gm-pat-form">
					<input type="hidden" name="token" value="<?= tohtml($gm_csrf) ?>">
					<input type="hidden" name="action" value="token_set">
					<input type="hidden" name="expected_actor" value="<?= tohtml($gm_actor) ?>">
					<input type="hidden" name="expected_is_admin" value="<?= tohtml($gm_expected_is_admin) ?>">
					<input type="hidden" name="scope" value="<?= tohtml($gm_expected_scope) ?>">
					<input type="hidden" name="expected_scope" value="<?= tohtml($gm_expected_scope) ?>">
					<input type="hidden" name="create_only" id="gm-pat-create-only" value="<?= empty($gm_vault_profiles) ? "1" : "0" ?>">
					<div class="gm-grid-2">
						<div class="gm-field">
							<label class="form-label" for="gm-pat-profile"><?= tohtml(_("Connection ID")) ?><?= gm_info_btn(_("Short identifier (lowercase letters, numbers, hyphens or underscores, e.g. default, personal, client-a).")) ?></label>
							<input type="text" class="form-control" id="gm-pat-profile" name="profile" value="<?= tohtml(empty($gm_vault_profiles) ? "default" : "") ?>" required pattern="[a-z0-9][a-z0-9_-]{0,31}" placeholder="personal">
						</div>
						<div class="gm-field">
							<label class="form-label" for="gm-pat-label"><?= tohtml(_("Label")) ?> <span class="optional">(<?= tohtml(_("Optional")) ?>)</span></label>
							<input type="text" class="form-control" id="gm-pat-label" name="label" placeholder="Personal GitHub / Client Org">
						</div>
					</div>
					<div class="gm-field">
						<label class="form-label" for="gm-pat-input" id="gm-pat-form-title"><?= tohtml(_("Fine-Grained Read-Only GitHub PAT")) ?></label>
						<input type="password" class="form-control" id="gm-pat-input" name="pat" required autocomplete="new-password" placeholder="github_pat_...">
					</div>
					<button type="submit" class="button"><i class="fas fa-lock"></i><?= tohtml(_("Encrypt & Save PAT")) ?></button>
				</form>
			</div>

			<?php if ($gm_is_admin) { ?>
				<details class="gm-adv-collapse u-mt10" id="gm-ssh-collapse">
					<summary>
						<i class="fas fa-key"></i>
						<span>
							<?= tohtml(_("Advanced: SSH deploy key for git@ / ssh:// URLs")) ?>
							(<?= tohtml($gm_ssh_configured ? _("Configured") : _("Not configured")) ?>)
						</span>
						<?= gm_info_btn(_("Not needed if your repositories use HTTPS with a connected GitHub PAT above. Only configure this for git@host:org/repo.git, non-GitHub SSH remotes, or orgs requiring SSH Deploy Keys.")) ?>
					</summary>
					<div class="panel u-mt10">
						<form method="post" action="/list/backup/github/">
							<input type="hidden" name="token" value="<?= tohtml($gm_csrf) ?>">
							<input type="hidden" name="action" value="ssh_key_set">
							<input type="hidden" name="expected_actor" value="<?= tohtml($gm_actor) ?>">
							<input type="hidden" name="expected_is_admin" value="<?= tohtml($gm_expected_is_admin) ?>">
							<div class="gm-field">
								<label class="form-label" for="gm-ssh-profile"><?= tohtml(_("Target GitHub Connection")) ?></label>
								<select class="form-select" id="gm-ssh-profile" name="profile">
									<?php
									$ssh_has_def = false;
									foreach ($gm_vault_profiles as $gp) {
										$gp_id = (string) ($gp["profile"] ?? "default");
										if ($gp_id === "default") $ssh_has_def = true;
										$gp_lbl = (string) (($gp["label"] ?? "") ?: ($gp_id === "default" ? _("Admin Default") : $gp_id));
									?>
										<option value="<?= tohtml($gp_id) ?>"><?= tohtml($gp_lbl . " (" . $gp_id . ")") ?></option>
									<?php } ?>
									<?php if (!$ssh_has_def) { ?>
										<option value="default">default</option>
									<?php } ?>
								</select>
							</div>
							<div class="gm-field">
								<label class="form-label" for="gm-ssh-input"><?= tohtml(_("SSH Private Key (encrypted in vault)")) ?></label>
								<textarea class="form-control" id="gm-ssh-input" name="ssh_key" rows="4" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"></textarea>
							</div>
							<button type="submit" class="button button-secondary"><i class="fas fa-key"></i><?= tohtml(_("Encrypt & Save SSH Key")) ?></button>
						</form>
					</div>
				</details>
			<?php } ?>
		</div>

		<div class="modal-options">
			<button type="button" class="button button-secondary gm-close-dialog" data-dialog="gm-modal-vault"><?= tohtml(_("Close")) ?></button>
		</div>
	</div>
</dialog>
<?php } ?>

<!-- Admin Settings Modal -->
<?php if ($gm_is_admin && !$gm_read_only) { ?>
<dialog class="modal gm-modal" id="gm-modal-settings">
	<form class="gm-modal-frame" method="post" action="/list/backup/github/">
		<input type="hidden" name="token" value="<?= tohtml($gm_csrf) ?>">
		<input type="hidden" name="action" value="settings_set">
		<input type="hidden" name="expected_actor" value="<?= tohtml($gm_actor) ?>">
		<input type="hidden" name="expected_is_admin" value="<?= tohtml($gm_expected_is_admin) ?>">

		<div class="gm-modal-head">
			<h2 class="modal-title"><?= tohtml(_("GitHub Mirrors Settings")) ?></h2>
			<button type="button" class="button button-secondary button-circle gm-close-dialog" data-dialog="gm-modal-settings" title="<?= tohtml(_("Close")) ?>">
				<i class="fas fa-xmark"></i>
			</button>
		</div>

		<div class="gm-modal-body">
			<div class="gm-grid-2">
				<div class="gm-field">
					<label class="form-label" for="gm-set-sched"><?= tohtml(_("Default Schedule")) ?><?= gm_info_btn(_("Global default schedule applied to mirrors set to Default (inherit). Choose Manual for on-demand only, or Custom cron to define exact 5-field cron timing.")) ?></label>
					<select class="form-select" id="gm-set-sched" name="default_schedule">
						<?php
						$ds_labels = [
							"daily" => _("Daily (once per day)"),
							"12h" => _("Every 12 hours"),
							"6h" => _("Every 6 hours"),
							"weekly" => _("Weekly"),
							"manual" => _("Manual only (no auto sync)"),
						];
						foreach ($ds_labels as $ds => $dl) {
						?>
							<option value="<?= tohtml($ds) ?>" <?= (!$gm_def_is_cron && $gm_def_sched === $ds) ? "selected" : "" ?>><?= tohtml($dl) ?></option>
						<?php } ?>
						<option value="custom" <?= $gm_def_is_cron ? "selected" : "" ?>><?= tohtml(_("Custom cron...")) ?></option>
					</select>
				</div>
				<div class="gm-field">
					<label class="form-label" for="gm-set-warn-days"><?= tohtml(_("PAT Expiry Warn Days")) ?><?= gm_info_btn(_("Number of days before GitHub PAT expiration when Drift Audit triggers a Warning and email alert (set 0 to disable).")) ?></label>
					<input type="number" class="form-control" id="gm-set-warn-days" name="token_expiry_warn_days" min="0" max="365" value="<?= tohtml((string) ($gm_settings["token_expiry_warn_days"] ?? 14)) ?>">
				</div>
			</div>

			<div class="gm-cron-panel" id="gm-set-cron-panel" style="display:<?= $gm_def_is_cron ? "block" : "none" ?>;">
				<div class="gm-cron-grid">
					<div class="gm-cron-col">
						<label for="gm-set-cron-min"><?= tohtml(_("Minute")) ?></label>
						<input type="text" class="form-control gm-cron-input" id="gm-set-cron-min" name="default_cron_min" value="<?= tohtml($gm_def_cron_parts[0]) ?>" maxlength="20">
					</div>
					<div class="gm-cron-col">
						<label for="gm-set-cron-hour"><?= tohtml(_("Hour")) ?></label>
						<input type="text" class="form-control gm-cron-input" id="gm-set-cron-hour" name="default_cron_hour" value="<?= tohtml($gm_def_cron_parts[1]) ?>" maxlength="20">
					</div>
					<div class="gm-cron-col">
						<label for="gm-set-cron-dom"><?= tohtml(_("Day")) ?></label>
						<input type="text" class="form-control gm-cron-input" id="gm-set-cron-dom" name="default_cron_dom" value="<?= tohtml($gm_def_cron_parts[2]) ?>" maxlength="20">
					</div>
					<div class="gm-cron-col">
						<label for="gm-set-cron-mon"><?= tohtml(_("Month")) ?></label>
						<input type="text" class="form-control gm-cron-input" id="gm-set-cron-mon" name="default_cron_mon" value="<?= tohtml($gm_def_cron_parts[3]) ?>" maxlength="20">
					</div>
					<div class="gm-cron-col">
						<label for="gm-set-cron-dow"><?= tohtml(_("Weekday")) ?></label>
						<input type="text" class="form-control gm-cron-input" id="gm-set-cron-dow" name="default_cron_dow" value="<?= tohtml($gm_def_cron_parts[4]) ?>" maxlength="20">
					</div>
				</div>
				<div class="hint gm-cron-hint"><?= tohtml(_("Standard 5-field cron (e.g. 30 1 * * * runs daily at 01:30).")) ?></div>
			</div>

			<div class="gm-grid-2">
				<div class="gm-field">
					<label class="form-label" for="gm-set-max-user"><?= tohtml(_("Max Mirrors per User (Global)")) ?><?= gm_info_btn(_("Default maximum number of self-service mirrors each non-admin user can add. Admin-assigned mirrors do not count against this limit.")) ?></label>
					<input type="number" class="form-control" id="gm-set-max-user" name="max_user_mirrors" min="1" max="500" value="<?= tohtml((string) ($gm_settings["max_user_mirrors"] ?? 10)) ?>">
				</div>
				<div class="gm-field">
					<label class="form-label" for="gm-set-max-accounts"><?= tohtml(_("Max GitHub Connections per User (Global)")) ?><?= gm_info_btn(_("Default maximum number of GitHub PAT connections each non-admin user can add to their Vault (1 to 20).")) ?></label>
					<input type="number" class="form-control" id="gm-set-max-accounts" name="max_user_accounts" min="1" max="20" value="<?= tohtml((string) ($gm_settings["max_user_accounts"] ?? 3)) ?>">
				</div>
			</div>

			<details class="gm-adv-collapse u-mb10" id="gm-uq-collapse" <?= count($gm_user_quotas) > 0 ? "open" : "" ?>>
				<summary>
					<i class="fas fa-sliders"></i>
					<span><?= tohtml(_("Per-User Quota Overrides")) ?> (<?= tohtml((string) count($gm_user_quotas)) ?>)</span>
					<?= gm_info_btn(_("Override global mirror and GitHub connection caps for specific HestiaCP users. Leave a field blank to inherit the global default. Admin-managed mirrors never count against user limits.")) ?>
				</summary>
				<div class="panel u-mt10">
					<datalist id="gm-users-datalist">
						<?php foreach ($gm_users as $u) { ?>
							<option value="<?= tohtml((string) $u) ?>">
						<?php } ?>
					</datalist>
					<div id="gm-uq-list">
						<?php foreach ($gm_user_quotas as $uq_name => $uq_vals) { ?>
							<div class="gm-uq-row">
								<input type="text" class="form-control" name="uq_user[]" list="gm-users-datalist" placeholder="<?= tohtml(_("Username")) ?>" autocomplete="off" required value="<?= tohtml((string) $uq_name) ?>">
								<input type="number" class="form-control" name="uq_mirrors[]" min="1" max="500" placeholder="<?= tohtml(_("Mirrors (inherit)")) ?>" value="<?= tohtml(isset($uq_vals["max_mirrors"]) && $uq_vals["max_mirrors"] !== null ? (string) $uq_vals["max_mirrors"] : "") ?>">
								<input type="number" class="form-control" name="uq_accounts[]" min="1" max="20" placeholder="<?= tohtml(_("Accounts (inherit)")) ?>" value="<?= tohtml(isset($uq_vals["max_accounts"]) && $uq_vals["max_accounts"] !== null ? (string) $uq_vals["max_accounts"] : "") ?>">
								<button type="button" class="button button-secondary gm-uq-remove" title="<?= tohtml(_("Remove")) ?>"><i class="fas fa-xmark"></i></button>
							</div>
						<?php } ?>
					</div>
					<template id="gm-uq-row-tpl">
						<div class="gm-uq-row">
							<input type="text" class="form-control" name="uq_user[]" list="gm-users-datalist" placeholder="<?= tohtml(_("Username")) ?>" autocomplete="off" required>
							<input type="number" class="form-control" name="uq_mirrors[]" min="1" max="500" placeholder="<?= tohtml(_("Mirrors (inherit)")) ?>">
							<input type="number" class="form-control" name="uq_accounts[]" min="1" max="20" placeholder="<?= tohtml(_("Accounts (inherit)")) ?>">
							<button type="button" class="button button-secondary gm-uq-remove" title="<?= tohtml(_("Remove")) ?>"><i class="fas fa-xmark"></i></button>
						</div>
					</template>
					<button type="button" class="button button-secondary" id="gm-uq-add">
						<i class="fas fa-plus icon-blue"></i><?= tohtml(_("Add User Override")) ?>
					</button>
				</div>
			</details>

			<div class="gm-field">
				<label class="form-label" for="gm-ignore-search"><?= tohtml(_("Ignored Repos (Rename-Proof IDs)")) ?><?= gm_info_btn(_("Select organization repositories to exclude from Drift Audit warnings. Repositories selected from GitHub are stored by immutable GitHub ID so renaming a repository does not re-trigger warnings, and any repository added to Mirrors is automatically removed from Ignore.")) ?></label>
				<input type="hidden" id="gm-set-ignore" name="audit_ignore_repos" value="<?= tohtml((string) ($gm_settings["audit_ignore_repos"] ?? "")) ?>">
				<div class="gm-chip-list" id="gm-ignore-chips"></div>
				<div style="display:flex; gap:8px; align-items:center; flex-wrap:wrap;">
					<select id="gm-ignore-profile" class="form-select gm-profile-select" aria-label="<?= tohtml(_("Filter ignored repos by GitHub connection")) ?>">
						<option value="all"><?= tohtml(_("All GitHub accounts")) ?></option>
						<?php foreach ($gm_pat_profiles as $gp) {
							$gp_id = (string) ($gp["profile"] ?? "default");
							$gp_lbl = (string) (($gp["label"] ?? "") ?: (!empty($gp["github_login"]) ? "@" . $gp["github_login"] : ($gp_id === "default" ? _("Default") : $gp_id)));
						?>
							<option value="<?= tohtml($gp_id) ?>"><?= tohtml($gp_lbl . ($gp_id !== "default" ? " (" . $gp_id . ")" : "")) ?></option>
						<?php } ?>
					</select>
					<input type="search" class="form-control" id="gm-ignore-search" style="flex:1; min-width:180px;" placeholder="<?= tohtml(_("Filter active unmirrored repos or type owner/repo...")) ?>">
					<button type="button" class="button button-secondary" id="gm-ignore-add-manual">
						<i class="fas fa-plus icon-blue"></i><?= tohtml(_("Add")) ?>
					</button>
					<button type="button" class="button button-secondary" id="gm-ignore-refresh">
						<i class="fas fa-arrows-rotate icon-blue"></i><?= tohtml(_("Refresh")) ?>
					</button>
				</div>
				<div class="gm-repo-picker-list gm-ignore-picker-list" id="gm-ignore-picker-list">
					<div class="u-text-center gm-picker-state hint"><?= tohtml(_("Loading repositories...")) ?></div>
				</div>
			</div>
			<div class="form-check u-mb5">
				<input class="form-check-input" type="checkbox" id="gm-set-allow-user" name="allow_user_mirrors" value="1" <?= !empty($gm_settings["allow_user_mirrors"]) ? "checked" : "" ?>>
				<label for="gm-set-allow-user"><?= tohtml(_("Allow users to manage their own mirrors")) ?><?= gm_info_btn(_("Lets non-admin HestiaCP users store their own encrypted GitHub PAT and mirror repositories into their own account. Admin-assigned mirrors always stay read-only to users.")) ?></label>
			</div>
			<div class="form-check u-mb5">
				<input class="form-check-input" type="checkbox" id="gm-set-api-audit" name="github_api_audit" value="1" <?= !empty($gm_settings["github_api_audit"]) ? "checked" : "" ?>>
				<label for="gm-set-api-audit"><?= tohtml(_("Enable GitHub API drift & PAT expiry audit")) ?><?= gm_info_btn(_("Detects renamed/transferred repositories, archived repos, branch changes, unmirrored org repos, and expiring GitHub PATs via the GitHub API.")) ?></label>
			</div>
			<div class="form-check u-mb5">
				<input class="form-check-input" type="checkbox" id="gm-set-unmirrored" name="audit_unmirrored_org_repos" value="1" <?= !empty($gm_settings["audit_unmirrored_org_repos"]) ? "checked" : "" ?>>
				<label for="gm-set-unmirrored"><?= tohtml(_("Warn on active non-fork organization repositories missing from mirror list")) ?></label>
			</div>
			<div class="gm-field">
				<label for="gm-set-panel-sched"><?= tohtml(_("Scheduled panel bell alerts")) ?><?= gm_info_btn(_("Controls admin panel bell cards emitted by scheduled/cron runs. Identical warnings/errors are suppressed for 24h and unread cards are replaced instead of stacking.")) ?></label>
				<?php $gm_pns = (string) ($gm_settings["panel_notify_scheduled"] ?? "warnings"); ?>
				<select class="form-select" id="gm-set-panel-sched" name="panel_notify_scheduled">
					<option value="warnings" <?= $gm_pns === "warnings" ? "selected" : "" ?>><?= tohtml(_("Errors & warnings (24h cooldown)")) ?></option>
					<option value="errors" <?= $gm_pns === "errors" ? "selected" : "" ?>><?= tohtml(_("Errors only")) ?></option>
					<option value="all" <?= $gm_pns === "all" ? "selected" : "" ?>><?= tohtml(_("All runs (deduplicated)")) ?></option>
					<option value="off" <?= $gm_pns === "off" ? "selected" : "" ?>><?= tohtml(_("Off")) ?></option>
				</select>
			</div>
			<div class="form-check u-mb5">
				<input class="form-check-input" type="checkbox" id="gm-set-warn-email" name="notify_on_warnings" value="1" <?= !empty($gm_settings["notify_on_warnings"]) ? "checked" : "" ?>>
				<label for="gm-set-warn-email"><?= tohtml(_("Email admin on drift/expiry warnings")) ?></label>
			</div>
			<div class="form-check">
				<input class="form-check-input" type="checkbox" id="gm-set-ok-email" name="notify_on_success" value="1" <?= !empty($gm_settings["notify_on_success"]) ? "checked" : "" ?>>
				<label for="gm-set-ok-email"><?= tohtml(_("Email admin on every successful run")) ?></label>
			</div>
		</div>

		<div class="modal-options">
			<button type="button" class="button button-secondary gm-close-dialog" data-dialog="gm-modal-settings"><?= tohtml(_("Cancel")) ?></button>
			<button type="submit" class="button"><i class="fas fa-floppy-disk"></i><?= tohtml(_("Save")) ?></button>
		</div>
	</form>
</dialog>
<?php } ?>

<!-- Logs Viewer Modal -->
<?php if (!$gm_read_only) { ?>
<dialog class="modal gm-modal" id="gm-modal-logs">
	<div class="gm-modal-frame">
		<div class="gm-modal-head">
			<h2 class="modal-title"><?= tohtml(_("GitHub Mirror Logs")) ?></h2>
			<button type="button" class="button button-secondary button-circle gm-close-dialog" data-dialog="gm-modal-logs" title="<?= tohtml(_("Close")) ?>">
				<i class="fas fa-xmark"></i>
			</button>
		</div>

		<div class="gm-modal-body">
			<div style="display:flex; gap:8px; margin-bottom:12px; align-items:center; flex-wrap:wrap;">
				<select class="form-select" id="gm-logs-filter" style="flex:1; min-width:200px;">
					<option value=""><?= tohtml(_("All visible repositories")) ?></option>
					<?php foreach ($gm_mirrors as $m) { ?>
						<option value="<?= tohtml((string) $m["id"]) ?>"><?= tohtml(($m["user"] ?? "") . " / " . ($m["slug"] ?: $m["repo_url"])) ?></option>
					<?php } ?>
				</select>
				<button type="button" class="button button-secondary" id="gm-logs-refresh">
					<i class="fas fa-arrows-rotate icon-blue"></i><?= tohtml(_("Refresh")) ?>
				</button>
				<a class="button button-secondary" id="gm-logs-download" href="/list/backup/github/?<?= tohtml(http_build_query(["ajax" => "logs", "download" => "1", "token" => $gm_csrf, "expected_actor" => $gm_actor, "expected_is_admin" => $gm_expected_is_admin])) ?>">
					<i class="fas fa-file-arrow-down icon-lightblue"></i><?= tohtml(_("Download")) ?>
				</a>
			</div>
			<pre class="gm-log-pre" id="gm-logs-content"><?= tohtml(_("Loading logs...")) ?></pre>
		</div>

		<div class="modal-options">
			<button type="button" class="button button-secondary gm-close-dialog" data-dialog="gm-modal-logs"><?= tohtml(_("Close")) ?></button>
		</div>
	</div>
</dialog>
<?php } ?>

<script>
document.addEventListener('DOMContentLoaded', function () {
	var csrfToken = <?= json_encode($gm_csrf, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?: '""' ?>;
	var gmActor = <?= json_encode($gm_actor, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?: '""' ?>;
	var gmIsAdmin = <?= $gm_is_admin ? "true" : "false" ?>;
	var gmExpectedCtxQs = '&expected_actor=' + encodeURIComponent(gmActor) + '&expected_is_admin=' + (gmIsAdmin ? '1' : '0');
	var cachedRepos = null;
	var pickerLoaded = false;

	// Sync dialog theme & scrollbar polarity with active HestiaCP theme
	var isDarkTheme = (function () {
		try {
			var bg = window.getComputedStyle(document.body).backgroundColor || '';
			var m = bg.match(/rgba?\((\d+),\s*(\d+),\s*(\d+)/);
			if (m) {
				var sum = parseInt(m[1], 10) + parseInt(m[2], 10) + parseInt(m[3], 10);
				return sum < 380;
			}
		} catch (_e) {}
		return false;
	})();

	var pageContainer = document.getElementById('gm-page-container');
	if (pageContainer) {
		pageContainer.classList.remove('gm-theme-dark', 'gm-theme-light');
		pageContainer.classList.add(isDarkTheme ? 'gm-theme-dark' : 'gm-theme-light');
	}

	document.querySelectorAll('.gm-banner-dismiss').forEach(function (btn) {
		btn.addEventListener('click', function () {
			var banner = btn.closest('.gm-banner');
			if (!banner || banner.classList.contains('is-dismissing')) return;
			banner.classList.add('is-dismissing');
			var removed = false;
			var cleanup = function () {
				if (removed) return;
				removed = true;
				banner.remove();
			};
			banner.addEventListener('transitionend', cleanup, { once: true });
			setTimeout(cleanup, 160);
		});
	});

	document.querySelectorAll('form[method="post"][action="/list/backup/github/"]').forEach(function (form) {
		form.addEventListener('submit', function (evt) {
			if (form.dataset.gmSubmitted === '1') {
				evt.preventDefault();
				return;
			}
			form.dataset.gmSubmitted = '1';
			form.querySelectorAll('button[type="submit"], input[type="submit"]').forEach(function (btn) {
				btn.disabled = true;
			});
		});
	});

	function openDialog(id) {
		var el = document.getElementById(id);
		if (el && typeof el.showModal === 'function') el.showModal();
	}
	function closeDialog(id) {
		var el = document.getElementById(id);
		if (el && typeof el.close === 'function') el.close();
	}

	document.querySelectorAll('dialog.gm-modal').forEach(function (dlg) {
		dlg.classList.add(isDarkTheme ? 'gm-theme-dark' : 'gm-theme-light');
		dlg.addEventListener('click', function (evt) {
			if (evt.target === dlg) {
				dlg.close();
			}
		});
	});

	document.querySelectorAll('.gm-close-dialog').forEach(function (btn) {
		btn.addEventListener('click', function () {
			closeDialog(btn.getAttribute('data-dialog'));
		});
	});

	var patFormWrap = document.getElementById('gm-pat-form-wrap');
	var patProfileInput = document.getElementById('gm-pat-profile');
	var patLabelInput = document.getElementById('gm-pat-label');
	var patFormTitle = document.getElementById('gm-pat-form-title');
	var patCreateOnlyInput = document.getElementById('gm-pat-create-only');
	var addConnBtn = document.getElementById('gm-btn-add-conn');
	if (addConnBtn && patFormWrap) {
		addConnBtn.addEventListener('click', function () {
			if (patCreateOnlyInput) patCreateOnlyInput.value = '1';
			if (patProfileInput) {
				patProfileInput.readOnly = false;
				patProfileInput.value = '';
				delete patProfileInput.dataset.touched;
			}
			if (patLabelInput) patLabelInput.value = '';
			if (patFormTitle) patFormTitle.textContent = 'Add Fine-Grained Read-Only GitHub PAT';
			patFormWrap.style.display = 'block';
		});
	}
	document.querySelectorAll('.gm-btn-rotate-conn').forEach(function (btn) {
		btn.addEventListener('click', function () {
			if (!patFormWrap) return;
			if (patCreateOnlyInput) patCreateOnlyInput.value = '0';
			var prof = btn.getAttribute('data-profile') || 'default';
			var lbl = btn.getAttribute('data-label') || '';
			if (patProfileInput) {
				patProfileInput.value = prof;
				patProfileInput.readOnly = true;
				patProfileInput.dataset.touched = '1';
			}
			if (patLabelInput) patLabelInput.value = lbl;
			if (patFormTitle) patFormTitle.textContent = 'Rotate Fine-Grained Read-Only GitHub PAT (' + prof + ')';
			patFormWrap.style.display = 'block';
		});
	});
	if (patProfileInput && patLabelInput) {
		patProfileInput.addEventListener('input', function () { patProfileInput.dataset.touched = '1'; });
		patLabelInput.addEventListener('input', function () {
			if (!patProfileInput.readOnly && !patProfileInput.dataset.touched) {
				var slug = patLabelInput.value.trim().toLowerCase().replace(/[^a-z0-9_-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 32);
				if (slug === 'all') slug = 'all-org';
				patProfileInput.value = slug;
			}
		});
	}

	var userInput = document.getElementById('gm-input-user');

	var repoInput = document.getElementById('gm-input-repo');
	var slugInput = document.getElementById('gm-input-slug');
	if (repoInput && slugInput) {
		repoInput.addEventListener('input', function () {
			var hid = document.getElementById('gm-input-repo-id');
			if (hid) hid.value = '';
			if (document.getElementById('gm-form-action').value === 'add' && !slugInput.dataset.touched) {
				var m = repoInput.value.trim().match(/([^/:]+?)(?:\.git)?$/);
				if (m) slugInput.value = m[1].replace(/[^A-Za-z0-9._-]/g, '-');
			}
		});
		slugInput.addEventListener('input', function () { slugInput.dataset.touched = '1'; });
	}

	function renderRepoPicker() {
		var listEl = document.getElementById('gm-picker-list');
		if (!listEl) return;
		listEl.innerHTML = '';
		if (!cachedRepos) {
			listEl.innerHTML = '<div class="u-text-center gm-picker-state hint">Loading repositories...</div>';
			return;
		}
		if (cachedRepos.error) {
			var errDiv = document.createElement('div');
			errDiv.className = 'inline-alert inline-alert-warning gm-picker-state';
			var errIcon = document.createElement('i');
			errIcon.className = 'fas fa-triangle-exclamation';
			errIcon.setAttribute('aria-hidden', 'true');
			var errSpan = document.createElement('span');
			errSpan.textContent = cachedRepos.error;
			errDiv.appendChild(errIcon);
			errDiv.appendChild(errSpan);
			listEl.appendChild(errDiv);
			if (!Array.isArray(cachedRepos.repos) || cachedRepos.repos.length === 0) {
				return;
			}
		}
		var q = (document.getElementById('gm-picker-search').value || '').toLowerCase().trim();
		var profSel = (document.getElementById('gm-picker-profile') || {}).value || 'all';
		var hideArch = document.getElementById('gm-filter-hide-archived').checked;
		var hideForks = document.getElementById('gm-filter-hide-forks').checked;
		var onlyUnmirrored = document.getElementById('gm-filter-unmirrored').checked;
		var hasMultiProf = Array.isArray(cachedRepos.profiles) && cachedRepos.profiles.length > 1;

		var items = (cachedRepos.repos || []).filter(function (r) {
			if (profSel !== 'all' && (r.profile || 'default') !== profSel) return false;
			if (hideArch && r.archived) return false;
			if (hideForks && r.fork) return false;
			if (onlyUnmirrored && r.already_mirrored) return false;
			if (q) {
				var hay = (r.full_name + ' ' + (r.description || '') + ' ' + (r.profile_label || '') + ' ' + (r.profile || '')).toLowerCase();
				if (hay.indexOf(q) === -1) return false;
			}
			return true;
		});

		if (items.length === 0) {
			var empty = document.createElement('div');
			empty.className = 'u-text-center gm-picker-state hint';
			empty.textContent = 'No matching repositories found.';
			listEl.appendChild(empty);
			return;
		}

		items.forEach(function (r) {
			var row = document.createElement('div');
			row.className = 'gm-repo-item';

			var left = document.createElement('div');
			var title = document.createElement('div');
			title.className = 'u-text-bold';
			title.textContent = r.full_name;
			left.appendChild(title);
			if (r.description) {
				var desc = document.createElement('div');
				desc.className = 'hint';
				desc.textContent = r.description;
				left.appendChild(desc);
			}

			var right = document.createElement('div');
			right.style.display = 'flex';
			right.style.gap = '6px';
			right.style.flexWrap = 'wrap';
			right.style.justifyContent = 'flex-end';

			if (hasMultiProf || (r.profile && r.profile !== 'default')) {
				var pTag = document.createElement('span');
				pTag.className = 'gm-tag';
				pTag.textContent = r.profile_label || r.profile || 'default';
				right.appendChild(pTag);
			}
			var vis = document.createElement('span');
			vis.className = 'gm-tag';
			vis.textContent = r.private ? 'Private' : 'Public';
			right.appendChild(vis);

			if (r.already_mirrored) {
				var mir = document.createElement('span');
				mir.className = 'gm-tag gm-tag-ok';
				mir.textContent = 'Mirrored (' + (r.mirrored_users || []).join(', ') + ')';
				right.appendChild(mir);
			} else if (r.already_ignored) {
				var ign = document.createElement('span');
				ign.className = 'gm-tag gm-tag-warn';
				ign.textContent = 'Ignored';
				right.appendChild(ign);
			}

			row.appendChild(left);
			row.appendChild(right);
			row.addEventListener('click', function () {
				listEl.querySelectorAll('.gm-repo-item').forEach(function (el) { el.classList.remove('is-selected'); });
				row.classList.add('is-selected');
				document.getElementById('gm-input-repo').value = r.clone_url;
				var hidRepoId = document.getElementById('gm-input-repo-id');
				if (hidRepoId) hidRepoId.value = r.repo_id ? String(r.repo_id) : '';
				var profInput = document.getElementById('gm-input-profile');
				if (profInput) profInput.value = r.profile || 'default';
				document.getElementById('gm-input-branch').value = r.default_branch || 'main';
				document.getElementById('gm-input-slug').value = r.name.replace(/[^A-Za-z0-9._-]/g, '-');
				delete document.getElementById('gm-input-slug').dataset.touched;
			});
			listEl.appendChild(row);
		});
	}

	function parseIgnoreTokens() {
		var inp = document.getElementById('gm-set-ignore');
		if (!inp) return [];
		var seen = {};
		var out = [];
		String(inp.value || '').split(/[\s,]+/).forEach(function (raw) {
			var tok = raw.trim();
			if (!tok) return;
			var mId = tok.match(/^id:([0-9]{1,20})$/i);
			var norm = mId ? ('id:' + mId[1]) : tok.replace(/[^A-Za-z0-9._/-]/g, '').replace(/^\/+|\/+$/g, '');
			if (!norm || norm.indexOf('..') !== -1 || (!mId && norm.indexOf(':') !== -1)) return;
			var k = norm.toLowerCase();
			if (!seen[k]) {
				seen[k] = true;
				out.push(norm);
			}
		});
		return out;
	}

	function setIgnoreTokens(tokens) {
		var inp = document.getElementById('gm-set-ignore');
		if (!inp) return;
		inp.value = tokens.join(', ');
		renderIgnorePicker();
	}

	function getIgnoreCatalogMaps() {
		var byId = {};
		var bySlug = {};
		if (cachedRepos && Array.isArray(cachedRepos.repos)) {
			cachedRepos.repos.forEach(function (r) {
				if (r.repo_id) byId[String(r.repo_id)] = r;
				if (r.full_name) bySlug[String(r.full_name).toLowerCase()] = r;
			});
		}
		return { byId: byId, bySlug: bySlug };
	}

	function renderIgnoreChips() {
		var wrap = document.getElementById('gm-ignore-chips');
		if (!wrap) return;
		wrap.innerHTML = '';
		var tokens = parseIgnoreTokens();
		if (tokens.length === 0) {
			var empty = document.createElement('span');
			empty.className = 'hint';
			empty.textContent = 'No ignored repositories selected.';
			wrap.appendChild(empty);
			return;
		}
		var maps = getIgnoreCatalogMaps();
		tokens.forEach(function (tok) {
			var chip = document.createElement('span');
			chip.className = 'gm-chip';
			var labelText = tok;
			var subId = '';
			if (tok.toLowerCase().indexOf('id:') === 0) {
				var rid = tok.slice(3);
				if (maps.byId[rid]) {
					labelText = maps.byId[rid].full_name;
					subId = '#' + rid;
				}
			}
			var lbl = document.createElement('span');
			lbl.textContent = labelText;
			chip.appendChild(lbl);
			if (subId) {
				var sid = document.createElement('span');
				sid.className = 'gm-chip-id';
				sid.textContent = subId;
				chip.appendChild(sid);
			}
			var rm = document.createElement('button');
			rm.type = 'button';
			rm.className = 'gm-chip-remove';
			rm.setAttribute('aria-label', 'Remove ' + labelText);
			rm.setAttribute('title', 'Remove');
			rm.textContent = '×';
			rm.addEventListener('click', function () {
				var next = parseIgnoreTokens().filter(function (x) { return x.toLowerCase() !== tok.toLowerCase(); });
				setIgnoreTokens(next);
			});
			chip.appendChild(rm);
			wrap.appendChild(chip);
		});
	}

	function renderIgnorePicker() {
		renderIgnoreChips();
		var listEl = document.getElementById('gm-ignore-picker-list');
		if (!listEl) return;
		listEl.innerHTML = '';
		if (!cachedRepos) {
			listEl.innerHTML = '<div class="u-text-center gm-picker-state hint">Loading repositories...</div>';
			return;
		}
		if (cachedRepos.error) {
			var errDiv = document.createElement('div');
			errDiv.className = 'inline-alert inline-alert-warning gm-picker-state';
			var errIcon = document.createElement('i');
			errIcon.className = 'fas fa-triangle-exclamation';
			errIcon.setAttribute('aria-hidden', 'true');
			var errSpan = document.createElement('span');
			errSpan.textContent = cachedRepos.error;
			errDiv.appendChild(errIcon);
			errDiv.appendChild(errSpan);
			listEl.appendChild(errDiv);
			if (!Array.isArray(cachedRepos.repos) || cachedRepos.repos.length === 0) {
				return;
			}
		}

		var tokens = parseIgnoreTokens();
		var activeIgnSet = {};
		tokens.forEach(function (t) { activeIgnSet[t.toLowerCase()] = true; });
		var q = ((document.getElementById('gm-ignore-search') || {}).value || '').toLowerCase().trim();
		var profIgn = (document.getElementById('gm-ignore-profile') || {}).value || 'all';
		var hasMultiProfIgn = Array.isArray(cachedRepos.profiles) && cachedRepos.profiles.length > 1;

		var seenIgn = {};
		var items = (cachedRepos.repos || []).filter(function (r) {
			if (profIgn !== 'all' && (r.profile || 'default') !== profIgn) return false;
			if (r.archived || r.fork || r.disabled || r.already_mirrored) return false;
			if (q) {
				var hay = (r.full_name + ' ' + (r.description || '') + ' ' + (r.repo_id || '') + ' ' + (r.profile_label || '') + ' ' + (r.profile || '')).toLowerCase();
				if (hay.indexOf(q) === -1) return false;
			}
			if (profIgn === 'all') {
				var dedupeKey = r.repo_id ? ('id:' + String(r.repo_id)) : String(r.full_name || '').toLowerCase();
				if (seenIgn[dedupeKey]) return false;
				seenIgn[dedupeKey] = true;
			}
			return true;
		});

		if (items.length === 0) {
			var empty = document.createElement('div');
			empty.className = 'u-text-center gm-picker-state hint';
			empty.textContent = 'No eligible unmirrored active repositories found.';
			listEl.appendChild(empty);
			return;
		}

		items.forEach(function (r) {
			var idTok = r.repo_id ? ('id:' + String(r.repo_id)) : r.full_name;
			var fnL = String(r.full_name || '').toLowerCase();
			var nmL = String(r.name || '').toLowerCase();
			var isIgnored = Boolean(activeIgnSet[idTok.toLowerCase()] || activeIgnSet[fnL] || activeIgnSet[nmL]);

			var row = document.createElement('div');
			row.className = 'gm-repo-item' + (isIgnored ? ' is-selected' : '');

			var left = document.createElement('div');
			var title = document.createElement('div');
			title.className = 'u-text-bold';
			title.textContent = r.full_name;
			left.appendChild(title);
			if (r.description) {
				var desc = document.createElement('div');
				desc.className = 'hint';
				desc.textContent = r.description;
				left.appendChild(desc);
			}

			var right = document.createElement('div');
			right.style.display = 'flex';
			right.style.gap = '6px';
			right.style.alignItems = 'center';

			if (hasMultiProfIgn || (r.profile && r.profile !== 'default')) {
				var pIgnTag = document.createElement('span');
				pIgnTag.className = 'gm-tag';
				pIgnTag.textContent = r.profile_label || r.profile || 'default';
				right.appendChild(pIgnTag);
			}
			if (r.repo_id) {
				var idTag = document.createElement('span');
				idTag.className = 'gm-tag';
				idTag.textContent = 'ID ' + String(r.repo_id);
				right.appendChild(idTag);
			}
			var vis = document.createElement('span');
			vis.className = 'gm-tag';
			vis.textContent = r.private ? 'Private' : 'Public';
			right.appendChild(vis);

			if (isIgnored) {
				var ignTag = document.createElement('span');
				ignTag.className = 'gm-tag gm-tag-warn';
				ignTag.textContent = 'Ignored';
				right.appendChild(ignTag);
			}

			row.appendChild(left);
			row.appendChild(right);
			row.addEventListener('click', function () {
				var cur = parseIgnoreTokens();
				var curHas = isIgnored;
				var next = cur.filter(function (x) {
					var xl = x.toLowerCase();
					return xl !== idTok.toLowerCase() && xl !== fnL && xl !== nmL;
				});
				if (!curHas) next.push(idTok);
				setIgnoreTokens(next);
			});
			listEl.appendChild(row);
		});
	}

	function loadGitHubCatalog(refresh) {
		var listEl = document.getElementById('gm-picker-list');
		if (listEl) listEl.innerHTML = '<div class="u-text-center gm-picker-state hint">Syncing repository list from GitHub...</div>';
		var ignListEl = document.getElementById('gm-ignore-picker-list');
		if (ignListEl) ignListEl.innerHTML = '<div class="u-text-center gm-picker-state hint">Syncing repository list from GitHub...</div>';
		var url = '/list/backup/github/?ajax=repos&token=' + encodeURIComponent(csrfToken) + gmExpectedCtxQs + (refresh ? '&refresh=1' : '');
		fetch(url, { credentials: 'same-origin' })
			.then(function (r) { return r.json(); })
			.then(function (data) {
				cachedRepos = data;
				pickerLoaded = true;
				renderRepoPicker();
				renderIgnorePicker();
			})
			.catch(function () {
				cachedRepos = { error: 'Failed to load repositories from GitHub.' };
				renderRepoPicker();
				renderIgnorePicker();
			});
	}

	var pickerSearch = document.getElementById('gm-picker-search');
	if (pickerSearch) pickerSearch.addEventListener('input', renderRepoPicker);
	var pickerProfSel = document.getElementById('gm-picker-profile');
	if (pickerProfSel) pickerProfSel.addEventListener('change', renderRepoPicker);
	['gm-filter-hide-archived', 'gm-filter-hide-forks', 'gm-filter-unmirrored'].forEach(function (fid) {
		var cb = document.getElementById(fid);
		if (cb) cb.addEventListener('change', renderRepoPicker);
	});
	var pickerRefresh = document.getElementById('gm-picker-refresh');
	if (pickerRefresh) pickerRefresh.addEventListener('click', function () { loadGitHubCatalog(true); });

	var tabPicker = document.getElementById('gm-tab-picker');
	var tabManual = document.getElementById('gm-tab-manual');
	var pickerPane = document.getElementById('gm-picker-pane');
	if (tabPicker && tabManual && pickerPane) {
		tabPicker.addEventListener('click', function () {
			tabPicker.setAttribute('aria-selected', 'true');
			tabManual.setAttribute('aria-selected', 'false');
			pickerPane.style.display = 'block';
			if (!pickerLoaded) loadGitHubCatalog(false);
		});
		tabManual.addEventListener('click', function () {
			tabPicker.setAttribute('aria-selected', 'false');
			tabManual.setAttribute('aria-selected', 'true');
			pickerPane.style.display = 'none';
		});
	}

	var addBtn = document.getElementById('gm-btn-add');
	function syncCronPanel(selectId, panelId, prefix, schedVal) {
		var sel = document.getElementById(selectId);
		var panel = document.getElementById(panelId);
		if (!sel || !panel) return;
		var v = (schedVal !== undefined ? String(schedVal) : sel.value || '').trim().toLowerCase();
		if (v.indexOf('cron:') === 0) {
			sel.value = 'custom';
			var parts = v.slice(5).split('_');
			var fields = ['min', 'hour', 'dom', 'mon', 'dow'];
			var defs = ['30', '1', '*', '*', '*'];
			for (var i = 0; i < 5; i++) {
				var inp = document.getElementById(prefix + fields[i]);
				if (inp) inp.value = (parts[i] && parts[i].trim()) ? parts[i].trim() : defs[i];
			}
			panel.style.display = 'block';
		} else {
			if (schedVal !== undefined) sel.value = v || 'inherit';
			panel.style.display = (sel.value === 'custom') ? 'block' : 'none';
		}
	}

	var mirrorSchedSel = document.getElementById('gm-input-schedule');
	if (mirrorSchedSel) {
		mirrorSchedSel.addEventListener('change', function () {
			syncCronPanel('gm-input-schedule', 'gm-mirror-cron-panel', 'gm-cron-');
		});
	}
	var setSchedSel = document.getElementById('gm-set-sched');
	if (setSchedSel) {
		setSchedSel.addEventListener('change', function () {
			syncCronPanel('gm-set-sched', 'gm-set-cron-panel', 'gm-set-cron-');
		});
	}

	// Reusable info popover anchored near active .gm-info-btn (hover + click + keyboard, top-layer aware for <dialog>)
	var infoPop = document.createElement('div');
	infoPop.id = 'gm-info-popover';
	infoPop.className = 'gm-info-pop ' + (isDarkTheme ? 'gm-theme-dark' : 'gm-theme-light');
	infoPop.setAttribute('role', 'tooltip');
	var activeInfoBtn = null;
	var pinnedInfoBtn = null;
	var hoverHideTimer = null;

	function clearHoverTimer() {
		if (hoverHideTimer) {
			clearTimeout(hoverHideTimer);
			hoverHideTimer = null;
		}
	}

	function hideInfoPop() {
		clearHoverTimer();
		infoPop.style.display = 'none';
		if (activeInfoBtn) activeInfoBtn.classList.remove('is-active');
		activeInfoBtn = null;
		pinnedInfoBtn = null;
	}

	function showInfoPop(btn) {
		clearHoverTimer();
		var text = btn.getAttribute('data-info') || '';
		if (!text) return;
		if (activeInfoBtn && activeInfoBtn !== btn) {
			activeInfoBtn.classList.remove('is-active');
		}
		var hostDialog = btn.closest('dialog[open]');
		var mountTarget = hostDialog || document.body;
		if (infoPop.parentElement !== mountTarget) {
			mountTarget.appendChild(infoPop);
		}
		infoPop.textContent = text;
		infoPop.style.visibility = 'hidden';
		infoPop.style.display = 'block';

		var r = btn.getBoundingClientRect();
		var popW = infoPop.offsetWidth || 260;
		var popH = infoPop.offsetHeight || 80;
		var left = Math.min(Math.max(8, r.left + r.width / 2 - popW / 2), window.innerWidth - popW - 8);
		var top = r.bottom + 8;
		if (top + popH > window.innerHeight - 8 && r.top - popH - 8 >= 8) {
			top = r.top - popH - 8;
		}
		infoPop.style.left = Math.round(left) + 'px';
		infoPop.style.top = Math.round(top) + 'px';
		infoPop.style.visibility = 'visible';
		btn.classList.add('is-active');
		activeInfoBtn = btn;
	}

	function scheduleHoverHide(btn) {
		clearHoverTimer();
		hoverHideTimer = setTimeout(function () {
			if (pinnedInfoBtn === btn) return;
			hideInfoPop();
		}, 140);
	}

	document.querySelectorAll('.gm-info-btn').forEach(function (btn) {
		btn.addEventListener('mouseenter', function () {
			clearHoverTimer();
			if (pinnedInfoBtn && pinnedInfoBtn !== btn) pinnedInfoBtn = null;
			showInfoPop(btn);
		});
		btn.addEventListener('mouseleave', function () {
			scheduleHoverHide(btn);
		});
		btn.addEventListener('focus', function () {
			clearHoverTimer();
			showInfoPop(btn);
		});
		btn.addEventListener('blur', function () {
			scheduleHoverHide(btn);
		});
		btn.addEventListener('click', function (evt) {
			evt.preventDefault();
			evt.stopPropagation();
			if (pinnedInfoBtn === btn && infoPop.style.display === 'block') {
				hideInfoPop();
			} else {
				pinnedInfoBtn = btn;
				showInfoPop(btn);
			}
		});
	});
	infoPop.addEventListener('mouseenter', function () {
		clearHoverTimer();
	});
	infoPop.addEventListener('mouseleave', function () {
		if (!pinnedInfoBtn) {
			clearHoverTimer();
			hoverHideTimer = setTimeout(hideInfoPop, 120);
		}
	});
	document.addEventListener('click', function (evt) {
		if (activeInfoBtn && !infoPop.contains(evt.target) && !evt.target.closest('.gm-info-btn')) {
			hideInfoPop();
		}
	});
	document.addEventListener('keydown', function (evt) {
		if (evt.key === 'Escape' && activeInfoBtn) hideInfoPop();
	});

	// Searchable per-account filter combobox in admin global view
	var filterBar = document.getElementById('gm-account-filter-bar');
	var filterWrap = document.getElementById('gm-account-filter');
	var filterBtn = document.getElementById('gm-account-filter-btn');
	var filterText = document.getElementById('gm-account-filter-text');
	var filterCountBadge = document.getElementById('gm-account-filter-count');
	var filterClearBtn = document.getElementById('gm-account-filter-clear');
	var filterMenu = document.getElementById('gm-account-filter-menu');
	var filterSearch = document.getElementById('gm-account-filter-search');
	var filterEmpty = document.getElementById('gm-account-filter-empty');
	var searchAccountInput = document.getElementById('gm-search-account');
	var footerCountEl = document.getElementById('gm-table-footer-count');
	if (footerCountEl && searchAccountInput) {
		footerCountEl.dataset.gmAccountLabel = searchAccountInput.value || '';
	}
	var toggleAllCb = document.querySelector('#gm-mirrors-table .js-toggle-all-checkbox');

	function closeAccountMenu() {
		if (!filterMenu || !filterBtn) return;
		filterMenu.hidden = true;
		filterBtn.setAttribute('aria-expanded', 'false');
	}

	function getVisibleAccountOptions() {
		if (!filterMenu) return [];
		return Array.prototype.filter.call(
			filterMenu.querySelectorAll('.gm-account-option'),
			function (opt) { return !opt.hidden; }
		);
	}

	function setFocusedAccountOption(targetOpt) {
		if (!filterMenu) return;
		filterMenu.querySelectorAll('.gm-account-option.is-focused').forEach(function (o) {
			o.classList.remove('is-focused');
		});
		if (targetOpt && !targetOpt.hidden) {
			targetOpt.classList.add('is-focused');
			if (typeof targetOpt.scrollIntoView === 'function') {
				targetOpt.scrollIntoView({ block: 'nearest' });
			}
		}
	}

	function filterAccountOptions(query) {
		if (!filterMenu) return;
		var q = String(query || '').toLowerCase().trim();
		var matched = 0;
		var firstMatch = null;
		filterMenu.querySelectorAll('.gm-account-option').forEach(function (opt) {
			var acc = (opt.getAttribute('data-account') || '').toLowerCase();
			var lbl = (opt.getAttribute('data-account-label') || '').toLowerCase();
			var show = acc === '' ? (q === '') : (!q || acc.indexOf(q) !== -1 || lbl.indexOf(q) !== -1);
			opt.hidden = !show;
			if (show && acc !== '') {
				matched++;
				if (!firstMatch) firstMatch = opt;
			}
		});
		setFocusedAccountOption(q ? firstMatch : null);
		if (filterEmpty) {
			filterEmpty.hidden = !(q && matched === 0);
		}
	}

	function applyAccountFilter(accLower, accLabel, accCount, updateUrl) {
		if (!filterBar) return;
		filterBar.querySelectorAll('.gm-account-option').forEach(function (opt) {
			var oAcc = (opt.getAttribute('data-account') || '').toLowerCase();
			var active = (oAcc === accLower);
			opt.classList.toggle('is-active', active);
			opt.setAttribute('aria-selected', active ? 'true' : 'false');
		});
		var visible = 0;
		document.querySelectorAll('#gm-mirrors-table .gm-mirror-row').forEach(function (row) {
			var rowUser = (row.getAttribute('data-sort-user') || '').toLowerCase();
			var hide = Boolean(accLower && rowUser !== accLower);
			row.classList.toggle('gm-row-hidden', hide);
			if (hide) {
				var cb = row.querySelector('.js-unit-checkbox');
				if (cb) cb.checked = false;
				row.classList.remove('selected');
			} else {
				visible++;
			}
		});
		if (filterBtn) filterBtn.classList.toggle('is-filtered', Boolean(accLower));
		if (filterText) filterText.textContent = accLabel || 'All accounts';
		if (filterCountBadge) filterCountBadge.textContent = String(typeof accCount === 'number' ? accCount : visible);
		if (filterClearBtn) filterClearBtn.hidden = !accLower;
		if (toggleAllCb) toggleAllCb.checked = false;
		if (searchAccountInput) searchAccountInput.value = accLabel || '';
		if (footerCountEl) {
			footerCountEl.dataset.gmAccountLabel = accLabel || '';
			footerCountEl.textContent = visible + (visible === 1 ? ' mirror' : ' mirrors') + (accLabel ? ' (' + accLabel + ')' : '');
		}
		var gmTbl = document.getElementById('gm-mirrors-table');
		if (gmTbl) {
			gmTbl.dispatchEvent(new CustomEvent('hestia:units-filter-change'));
		}
		if (updateUrl && window.history && window.history.replaceState) {
			try {
				var u = new URL(window.location.href);
				if (accLabel) u.searchParams.set('account', accLabel);
				else u.searchParams.delete('account');
				window.history.replaceState(null, '', u.pathname + u.search + u.hash);
			} catch (e) {}
		}
	}

	if (filterBar && filterBtn && filterMenu) {
		filterBtn.addEventListener('click', function () {
			var opening = Boolean(filterMenu.hidden);
			filterMenu.hidden = !opening;
			filterBtn.setAttribute('aria-expanded', opening ? 'true' : 'false');
			if (opening && filterSearch) {
				filterSearch.value = '';
				filterAccountOptions('');
				setTimeout(function () { filterSearch.focus(); }, 0);
			}
		});
		if (filterSearch) {
			filterSearch.addEventListener('input', function () {
				filterAccountOptions(filterSearch.value);
			});
			filterSearch.addEventListener('keydown', function (evt) {
				if (evt.key === 'Escape') {
					evt.preventDefault();
					closeAccountMenu();
					filterBtn.focus();
				} else if (evt.key === 'ArrowDown' || evt.key === 'ArrowUp') {
					evt.preventDefault();
					var visOpts = getVisibleAccountOptions();
					if (!visOpts.length) return;
					var curFocused = filterMenu.querySelector('.gm-account-option.is-focused');
					var idx = visOpts.indexOf(curFocused);
					var nextIdx = evt.key === 'ArrowDown'
						? (idx + 1) % visOpts.length
						: (idx <= 0 ? visOpts.length - 1 : idx - 1);
					setFocusedAccountOption(visOpts[nextIdx]);
				} else if (evt.key === 'Enter') {
					var vis = getVisibleAccountOptions();
					if (!vis.length) return;
					evt.preventDefault();
					var chosen = filterMenu.querySelector('.gm-account-option.is-focused');
					if (!chosen || chosen.hidden) chosen = vis[0];
					chosen.click();
				}
			});
		}
		filterMenu.querySelectorAll('.gm-account-option').forEach(function (opt) {
			opt.addEventListener('click', function () {
				var accLower = (opt.getAttribute('data-account') || '').toLowerCase();
				var accLabel = opt.getAttribute('data-account-label') || '';
				var accCount = parseInt(opt.getAttribute('data-count') || '0', 10);
				applyAccountFilter(accLower, accLabel, isNaN(accCount) ? undefined : accCount, true);
				closeAccountMenu();
			});
		});
		if (filterClearBtn) {
			filterClearBtn.addEventListener('click', function () {
				applyAccountFilter('', '', undefined, true);
				closeAccountMenu();
			});
		}
		document.addEventListener('click', function (evt) {
			if (filterWrap && !filterMenu.hidden && !filterWrap.contains(evt.target)) {
				closeAccountMenu();
			}
		});
		document.addEventListener('keydown', function (evt) {
			if (evt.key === 'Escape' && !filterMenu.hidden) {
				closeAccountMenu();
				filterBtn.focus();
			}
		});
	}
	if (toggleAllCb) {
		toggleAllCb.addEventListener('change', function () {
			setTimeout(function () {
				document.querySelectorAll('#gm-mirrors-table .gm-mirror-row.gm-row-hidden .js-unit-checkbox').forEach(function (cb) {
					cb.checked = false;
					var r = cb.closest('.gm-mirror-row');
					if (r) r.classList.remove('selected');
				});
			}, 0);
		});
	}

	if (addBtn) {
		addBtn.addEventListener('click', function () {
			document.getElementById('gm-modal-title').textContent = 'Add GitHub Mirror';
			document.getElementById('gm-form-action').value = 'add';
			document.getElementById('gm-form-mirror-id').value = '';
			document.getElementById('gm-picker-section').style.display = 'block';
			if (tabPicker && tabManual && pickerPane) {
				tabPicker.setAttribute('aria-selected', 'true');
				tabManual.setAttribute('aria-selected', 'false');
				pickerPane.style.display = 'block';
			}
			document.getElementById('gm-input-repo').value = '';
			var hidRepoIdOpen = document.getElementById('gm-input-repo-id');
			if (hidRepoIdOpen) hidRepoIdOpen.value = '';
			var profInputOpen = document.getElementById('gm-input-profile');
			if (profInputOpen) {
				profInputOpen.querySelectorAll('option[data-temp-user-profile="1"]').forEach(function (o) { o.remove(); });
				profInputOpen.disabled = false;
				if (profInputOpen.options.length > 0) {
					profInputOpen.value = 'default';
					if (!profInputOpen.value) profInputOpen.selectedIndex = 0;
				}
			}
			if (pickerProfSel) pickerProfSel.value = 'all';
			document.getElementById('gm-input-branch').value = 'main';
			document.getElementById('gm-input-slug').value = '';
			delete document.getElementById('gm-input-slug').dataset.touched;
			syncCronPanel('gm-input-schedule', 'gm-mirror-cron-panel', 'gm-cron-', 'inherit');
			document.getElementById('gm-input-ret').value = 'overwrite';
			document.getElementById('gm-input-ret-count').value = '1';
			if (userInput && userInput.tagName === 'SELECT') userInput.disabled = false;
			openDialog('gm-modal-mirror');
			if (!pickerLoaded) loadGitHubCatalog(false);
		});
	}

	document.querySelectorAll('.gm-btn-row-edit').forEach(function (btn) {
		btn.addEventListener('click', function (evt) {
			evt.preventDefault();
			var row = btn.closest('.gm-mirror-row');
			var m = JSON.parse(row.getAttribute('data-json') || '{}');
			document.getElementById('gm-modal-title').textContent = 'Edit GitHub Mirror';
			document.getElementById('gm-form-action').value = 'edit';
			document.getElementById('gm-form-mirror-id').value = m.id || '';
			document.getElementById('gm-picker-section').style.display = 'none';
			var ridEl = document.getElementById('gm-input-repo-id');
			if (ridEl) ridEl.value = '';
			var profEditEl = document.getElementById('gm-input-profile');
			if (profEditEl) {
				profEditEl.querySelectorAll('option[data-temp-user-profile="1"]').forEach(function (o) { o.remove(); });
				var curProf = m.github_profile || 'default';
				if (gmIsAdmin && m.managed_by === 'user') {
					var tempOpt = document.createElement('option');
					tempOpt.value = curProf;
					tempOpt.textContent = (m.github_profile_label || curProf) + ' (user vault)';
					tempOpt.setAttribute('data-temp-user-profile', '1');
					profEditEl.appendChild(tempOpt);
					profEditEl.value = curProf;
					profEditEl.disabled = true;
				} else {
					profEditEl.disabled = false;
					profEditEl.value = curProf;
					if (!profEditEl.value && profEditEl.options.length > 0) profEditEl.selectedIndex = 0;
				}
			}
			document.getElementById('gm-input-repo').value = m.repo_url || '';
			document.getElementById('gm-input-branch').value = m.branch || 'main';
			if (userInput) {
				userInput.value = m.user || '';
				if (userInput.tagName === 'SELECT') userInput.disabled = true;
			}
			var dp = m.dest_path || '';
			document.getElementById('gm-input-slug').value = dp.replace(/^git\//, '');
			document.getElementById('gm-input-slug').dataset.touched = '1';
			syncCronPanel('gm-input-schedule', 'gm-mirror-cron-panel', 'gm-cron-', m.schedule || 'inherit');
			document.getElementById('gm-input-ret').value = m.retention_mode || 'overwrite';
			document.getElementById('gm-input-ret-count').value = String(m.retention_count || 1);
			openDialog('gm-modal-mirror');
		});
	});

	document.querySelectorAll('.gm-btn-row-del').forEach(function (btn) {
		btn.addEventListener('click', function () {
			var row = btn.closest('.gm-mirror-row');
			var m = JSON.parse(row.getAttribute('data-json') || '{}');
			var actEl = document.getElementById('gm-del-action');
			var bulkEl = document.getElementById('gm-del-bulk-ids');
			var purgeEl = document.getElementById('gm-del-purge');
			if (actEl) actEl.value = 'delete';
			if (bulkEl) bulkEl.innerHTML = '';
			document.getElementById('gm-del-id').value = m.id || '';
			if (purgeEl) purgeEl.checked = true;
			document.getElementById('gm-del-desc').textContent = 'Remove mirror "' + (m.slug || m.repo_url) + '" (' + m.user + ' -> ' + m.dest_path + ')?';
			openDialog('gm-modal-delete');
		});
	});

	var bulkForm = document.getElementById('gm-bulk-form');
	var bulkAction = document.getElementById('gm-bulk-action');
	if (bulkForm && bulkAction) {
		bulkForm.addEventListener('submit', function (evt) {
			if (bulkAction.value !== 'bulk_delete') return;
			var checked = Array.prototype.slice.call(document.querySelectorAll('.js-unit-checkbox:checked'));
			if (!checked.length) return;
			evt.preventDefault();
			evt.stopImmediatePropagation();
			evt.stopPropagation();
			var actEl = document.getElementById('gm-del-action');
			var idEl = document.getElementById('gm-del-id');
			var bulkEl = document.getElementById('gm-del-bulk-ids');
			var purgeEl = document.getElementById('gm-del-purge');
			if (actEl) actEl.value = 'bulk_delete';
			if (idEl) idEl.value = '';
			if (bulkEl) {
				bulkEl.innerHTML = '';
				checked.forEach(function (cb) {
					var inp = document.createElement('input');
					inp.type = 'hidden';
					inp.name = 'mirror[]';
					inp.value = cb.value;
					bulkEl.appendChild(inp);
				});
			}
			var names = [];
			checked.slice(0, 3).forEach(function (cb) {
				var row = cb.closest('.gm-mirror-row');
				if (!row) return;
				try {
					var m = JSON.parse(row.getAttribute('data-json') || '{}');
					if (m.slug || m.repo_url) names.push(m.slug || m.repo_url);
				} catch (e) {}
			});
			var desc = 'Remove ' + checked.length + ' selected mirror(s)?';
			if (names.length) {
				desc += ' (' + names.join(', ') + (checked.length > 3 ? ', ...' : '') + ')';
			}
			document.getElementById('gm-del-desc').textContent = desc;
			if (purgeEl) purgeEl.checked = true;
			openDialog('gm-modal-delete');
		}, true);
	}

	var vaultBtn = document.getElementById('gm-btn-vault');
	if (vaultBtn) vaultBtn.addEventListener('click', function () { openDialog('gm-modal-vault'); });

	var settingsBtn = document.getElementById('gm-btn-settings');
	if (settingsBtn) {
		settingsBtn.addEventListener('click', function () {
			renderIgnorePicker();
			openDialog('gm-modal-settings');
			if (!pickerLoaded) loadGitHubCatalog(false);
		});
	}
	var ignoreSearch = document.getElementById('gm-ignore-search');
	var ignoreProfSel = document.getElementById('gm-ignore-profile');
	var ignoreAddBtn = document.getElementById('gm-ignore-add-manual');
	var ignoreRefreshBtn = document.getElementById('gm-ignore-refresh');
	if (ignoreProfSel) ignoreProfSel.addEventListener('change', renderIgnorePicker);

	var uqList = document.getElementById('gm-uq-list');
	var uqTpl = document.getElementById('gm-uq-row-tpl');
	var uqAddBtn = document.getElementById('gm-uq-add');
	function bindUqRemove(btn) {
		btn.addEventListener('click', function () {
			var r = btn.closest('.gm-uq-row');
			if (r) r.remove();
		});
	}
	if (uqList) {
		uqList.querySelectorAll('.gm-uq-remove').forEach(bindUqRemove);
	}
	if (uqAddBtn && uqList && uqTpl) {
		uqAddBtn.addEventListener('click', function () {
			var frag = uqTpl.content.cloneNode(true);
			var rm = frag.querySelector('.gm-uq-remove');
			if (rm) bindUqRemove(rm);
			uqList.appendChild(frag);
		});
	}
	function addManualIgnoreEntry() {
		if (!ignoreSearch) return;
		var raw = (ignoreSearch.value || '').trim();
		if (!raw) return;
		var mId = raw.match(/^id:([0-9]{1,20})$/i);
		var tok = mId ? ('id:' + mId[1]) : raw.replace(/[^A-Za-z0-9._/-]/g, '').replace(/^\/+|\/+$/g, '');
		if (!tok || tok.indexOf('..') !== -1 || (!mId && tok.indexOf(':') !== -1)) return;
		var maps = getIgnoreCatalogMaps();
		var matched = mId ? maps.byId[mId[1]] : maps.bySlug[tok.toLowerCase()];
		if (matched && matched.already_mirrored) return;
		if (matched && matched.repo_id) tok = 'id:' + String(matched.repo_id);
		var cur = parseIgnoreTokens();
		if (!cur.some(function (x) { return x.toLowerCase() === tok.toLowerCase(); })) {
			cur.push(tok);
			setIgnoreTokens(cur);
		}
		ignoreSearch.value = '';
		renderIgnorePicker();
	}
	if (ignoreSearch) {
		ignoreSearch.addEventListener('input', renderIgnorePicker);
		ignoreSearch.addEventListener('keydown', function (evt) {
			if (evt.key === 'Enter') {
				evt.preventDefault();
				addManualIgnoreEntry();
			}
		});
	}
	if (ignoreAddBtn) ignoreAddBtn.addEventListener('click', addManualIgnoreEntry);
	if (ignoreRefreshBtn) ignoreRefreshBtn.addEventListener('click', function () { loadGitHubCatalog(true); });

	function updateLogDownloadHref(id) {
		var dl = document.getElementById('gm-logs-download');
		if (!dl) return;
		dl.href = '/list/backup/github/?ajax=logs&download=1&token=' + encodeURIComponent(csrfToken) + gmExpectedCtxQs + (id ? '&id=' + encodeURIComponent(id) : '');
	}

	function fetchLogs(id) {
		updateLogDownloadHref(id);
		var pre = document.getElementById('gm-logs-content');
		if (pre) pre.textContent = 'Loading logs...';
		var url = '/list/backup/github/?ajax=logs&token=' + encodeURIComponent(csrfToken) + gmExpectedCtxQs + (id ? '&id=' + encodeURIComponent(id) : '');
		fetch(url, { credentials: 'same-origin' })
			.then(function (r) {
				return r.text().then(function (body) {
					var data = null;
					try {
						data = JSON.parse(body);
					} catch (e) {
						data = null;
					}
					return { ok: r.ok, status: r.status, data: data };
				});
			})
			.then(function (res) {
				if (!pre) return;
				var data = res.data;
				if (!res.ok || !data || typeof data !== 'object') {
					var errMsg = (data && typeof data.error === 'string' && data.error)
						? data.error
						: ('Failed to load logs (HTTP ' + res.status + ').');
					pre.textContent = errMsg;
					return;
				}
				if (typeof data.error === 'string' && data.error) {
					pre.textContent = data.error;
					return;
				}
				var lines = Array.isArray(data.lines) ? data.lines : [];
				pre.textContent = lines.length ? lines.join('\n') : 'No matching log entries found.';
				pre.scrollTop = pre.scrollHeight;
			})
			.catch(function () {
				if (pre) pre.textContent = 'Failed to load logs.';
			});
	}

	var logsBtn = document.getElementById('gm-btn-logs');
	var logsFilter = document.getElementById('gm-logs-filter');
	var logsRefresh = document.getElementById('gm-logs-refresh');
	if (logsBtn) {
		logsBtn.addEventListener('click', function () {
			if (logsFilter) logsFilter.value = '';
			openDialog('gm-modal-logs');
			fetchLogs('');
		});
	}
	if (logsFilter) logsFilter.addEventListener('change', function () { fetchLogs(logsFilter.value); });
	if (logsRefresh) logsRefresh.addEventListener('click', function () { fetchLogs(logsFilter ? logsFilter.value : ''); });
	document.querySelectorAll('.gm-btn-row-logs').forEach(function (btn) {
		btn.addEventListener('click', function (evt) {
			evt.preventDefault();
			var id = btn.getAttribute('data-id') || '';
			if (logsFilter) logsFilter.value = id;
			openDialog('gm-modal-logs');
			fetchLogs(id);
		});
	});

	// Poll every 3s while any mirror is SYNCING
	if (document.querySelectorAll('.gm-is-syncing').length > 0) {
		var timer = setInterval(function () {
			fetch('/list/backup/github/?ajax=status&token=' + encodeURIComponent(csrfToken) + gmExpectedCtxQs, { credentials: 'same-origin' })
				.then(function (r) {
					if (r.status === 409) {
						clearInterval(timer);
						return null;
					}
					return r.json();
				})
				.then(function (data) {
					if (data && data.summary && Number(data.summary.syncing || 0) === 0) {
						clearInterval(timer);
						window.location.reload();
					}
				})
				.catch(function () {});
		}, 3000);
	}
});
</script>
