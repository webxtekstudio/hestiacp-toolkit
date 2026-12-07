<?php

declare(strict_types=1);

// Prevent direct HTTP execution under /js/custom_scripts/
if (!defined("HESTIA_DIR_BIN")) {
	http_response_code(404);
	exit();
}

$hst_gm_req_path = parse_url((string) ($_SERVER["REQUEST_URI"] ?? "/"), PHP_URL_PATH) ?: "/";
if ($hst_gm_req_path !== "/list/backup/" || !empty($_GET["backup"])) {
	unset($hst_gm_req_path);
	return;
}

$hst_gm_label = function_exists("_") ? _("GitHub") : "GitHub";
$hst_gm_title = function_exists("_") ? _("GitHub Mirrors") : "GitHub Mirrors";
$hst_gm_payload = json_encode(
	[
		"href" => "/list/backup/github/",
		"label" => $hst_gm_label,
		"title" => $hst_gm_title,
	],
	JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT,
);

if (is_string($hst_gm_payload)) {
	echo "<style>\n";
	echo "@media (min-width: 960px) {\n";
	echo "  .toolbar .toolbar-buttons .button { white-space: nowrap; padding-left: 8px; padding-right: 8px; margin-right: 6px; }\n";
	echo "  .toolbar .toolbar-buttons .button:last-child { margin-right: 0; }\n";
	echo "  .toolbar .toolbar-sorting-toggle { white-space: nowrap; }\n";
	echo "  .toolbar .toolbar-right .form-select { max-width: 145px; }\n";
	echo "  .toolbar .toolbar-search .form-control { max-width: 135px; }\n";
	echo "}\n";
	echo "</style>\n";
	echo "<script>\n";
	echo "document.addEventListener('DOMContentLoaded', function () {\n";
	echo "  var cfg = " . $hst_gm_payload . ";\n";
	echo "  var bar = document.querySelector('.toolbar .toolbar-buttons');\n";
	echo "  if (!bar || bar.querySelector('[data-gm-nav]')) return;\n";
	echo "  var a = document.createElement('a');\n";
	echo "  a.href = cfg.href;\n";
	echo "  a.title = cfg.title;\n";
	echo "  a.className = 'button button-secondary';\n";
	echo "  a.setAttribute('data-gm-nav', '1');\n";
	echo "  var icon = document.createElement('i');\n";
	echo "  icon.className = 'fas fa-code-branch icon-purple';\n";
	echo "  a.appendChild(icon);\n";
	echo "  a.appendChild(document.createTextNode(' ' + cfg.label));\n";
	echo "  bar.appendChild(a);\n";
	echo "});\n";
	echo "</script>\n";
}

unset($hst_gm_req_path, $hst_gm_label, $hst_gm_title, $hst_gm_payload);
