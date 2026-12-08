<?php

declare(strict_types=1);

use function Hestiacp\quoteshellarg\quoteshellarg;

$TAB = "BACKUP";

// Main include
include $_SERVER["DOCUMENT_ROOT"] . "/inc/main.php";

/**
 * Execute v-github-mirror-ctl via sudo without shell interpolation.
 */
function gm_run_ctl(array $args, ?string $stdin = null): array {
	global $gm_is_impersonating;
	$prefix = ["/usr/bin/sudo", "/usr/local/hestia/bin/v-github-mirror-ctl"];
	if (!empty($gm_is_impersonating)) {
		$prefix[] = "--impersonated";
	}
	$cmd = array_merge($prefix, $args);
	$descriptors = [
		0 => ["pipe", "r"],
		1 => ["pipe", "w"],
		2 => ["pipe", "w"],
	];
	$proc = proc_open($cmd, $descriptors, $pipes);
	if (!is_resource($proc)) {
		return ["rc" => 1, "stdout" => "", "stderr" => "Failed to invoke v-github-mirror-ctl"];
	}
	if ($stdin !== null) {
		fwrite($pipes[0], $stdin);
	}
	fclose($pipes[0]);
	$stdout = stream_get_contents($pipes[1]);
	$stderr = stream_get_contents($pipes[2]);
	fclose($pipes[1]);
	fclose($pipes[2]);
	$rc = proc_close($proc);
	return [
		"rc" => $rc,
		"stdout" => is_string($stdout) ? $stdout : "",
		"stderr" => is_string($stderr) ? trim($stderr) : "",
	];
}

/**
 * Sanitize and validate a GitHub connection profile ID.
 * Returns null if a non-empty input fails strict slug validation (fail closed).
 */
function gm_sanitize_profile(?string $raw, bool $allow_all = false): ?string {
	$v = strtolower(trim((string) $raw));
	if ($v === "" || $v === "default") {
		return "default";
	}
	if ($allow_all && $v === "all") {
		return "all";
	}
	if (preg_match('/^[a-z0-9][a-z0-9_-]{0,31}$/', $v) === 1 && $v !== "all") {
		return $v;
	}
	return null;
}

/**
 * Verify CSRF token against current session token using constant-time comparison.
 */

function gm_valid_csrf(?string $provided): bool {
	$session_token = is_string($_SESSION["token"] ?? null) ? $_SESSION["token"] : "";
	return is_string($provided) && $session_token !== "" && hash_equals($session_token, $provided);
}

/**
 * Strip control characters, Python tracebacks, and internal filesystem paths from error messages.
 */
function gm_safe_error_msg(string $raw, string $fallback): string {
	$msg = trim($raw);
	if ($msg === "") {
		return $fallback;
	}
	if (stripos($msg, "Traceback (most recent call last):") !== false) {
		$lines = preg_split('/\r\n|\r|\n/', $msg) ?: [];
		$picked = "";
		for ($idx = count($lines) - 1; $idx >= 0; $idx--) {
			$ln = trim($lines[$idx]);
			if ($ln === "" || str_starts_with($ln, 'File "') || str_starts_with($ln, "Traceback ")) {
				continue;
			}
			$picked = $ln;
			break;
		}
		$msg = $picked !== "" ? $picked : $fallback;
	}
	$msg = preg_replace('/File\s+"[^"]+",\s+line\s+\d+(?:,\s+in\s+[^\s]+)?/i', "", $msg) ?? $msg;
	$msg = preg_replace('/[\x00-\x1F\x7F]+/', " ", $msg) ?? $msg;
	$msg = preg_replace('#/(?:etc/hestiacp-github-mirror(?:\.d)?|var/(?:lib|log|run)/hestiacp-github-mirror|var/log/hestia|usr/local/hestia|home/[A-Za-z0-9._-]+)(?:/[^\s\'",;)\]]*)?#', "[path]", $msg) ?? $msg;
	$msg = preg_replace('/\s{2,}/', " ", $msg) ?? $msg;
	$msg = rtrim(trim($msg), "\\");
	if ($msg === "") {
		return $fallback;
	}
	if (function_exists("mb_strlen") && function_exists("mb_substr")) {
		if (mb_strlen($msg, "UTF-8") > 280) {
			$msg = mb_substr($msg, 0, 277, "UTF-8") . "...";
		}
	} elseif (strlen($msg) > 280) {
		$msg = substr($msg, 0, 277) . "...";
	}
	return $msg;
}

$gm_is_admin_ctx = (($_SESSION["userContext"] ?? "") === "admin");
$gm_is_impersonating = $gm_is_admin_ctx && !empty($_SESSION["look"]);
$gm_actor = $gm_is_impersonating
	? (string) $_SESSION["look"]
	: (string) ($_SESSION["user"] ?? "");
$gm_is_effective_admin = $gm_is_admin_ctx && !$gm_is_impersonating;
$gm_view_user = $gm_is_impersonating
	? $gm_actor
	: ($gm_is_effective_admin ? "all" : $gm_actor);
$gm_is_read_only = !empty($read_only);

/**
 * Verify that request context parameters match the active HestiaCP session/impersonation state.
 */
function gm_expected_context_ok(array $input, bool $check_scope = false): bool {
	global $gm_actor, $gm_is_effective_admin;
	$exp_actor = trim((string) ($input["expected_actor"] ?? ""));
	$exp_admin = trim((string) ($input["expected_is_admin"] ?? ""));
	$cur_admin = $gm_is_effective_admin ? "1" : "0";
	if ($gm_actor === "" || $exp_actor !== $gm_actor || $exp_admin !== $cur_admin) {
		return false;
	}
	if ($check_scope) {
		$exp_scope = trim((string) ($input["expected_scope"] ?? ""));
		$req_scope = trim((string) ($input["scope"] ?? ""));
		if (!in_array($exp_scope, ["admin", "user"], true) || $req_scope !== $exp_scope) {
			return false;
		}
		if (!$gm_is_effective_admin && $exp_scope !== "user") {
			return false;
		}
	}
	return true;
}

// AJAX JSON & Log Download endpoints (GET)
if (isset($_GET["ajax"]) && is_string($_GET["ajax"])) {
	$ajax_mode = $_GET["ajax"];
	header("X-Content-Type-Options: nosniff");

	if ($ajax_mode === "download") {
		if (!gm_valid_csrf(is_string($_GET["token"] ?? null) ? $_GET["token"] : null)) {
			http_response_code(403);
			exit("Invalid CSRF token");
		}
		if ($gm_is_read_only) {
			http_response_code(403);
			exit("Action not allowed in read-only mode");
		}
		if (!gm_expected_context_ok($_GET)) {
			$_SESSION["gm_error_msg"] = _("Session account changed. Reload the page and try again.");
			header("Location: /list/backup/github/", true, 303);
			exit();
		}
		$raw_id = is_string($_GET["id"] ?? null) ? trim($_GET["id"]) : "";
		if (preg_match('/^[a-fA-F0-9]{6,32}$/', $raw_id) !== 1) {
			$_SESSION["gm_error_msg"] = _("Invalid mirror ID.");
			header("Location: /list/backup/github/", true, 303);
			exit();
		}
		$list_res = gm_run_ctl(["list", "--json", "--actor", $gm_actor, "--view-user", $gm_view_user]);
		$list_data = json_decode($list_res["stdout"], true);
		$target_mirror = null;
		if ($list_res["rc"] === 0 && is_array($list_data)) {
			foreach (($list_data["mirrors"] ?? []) as $item) {
				if (($item["id"] ?? "") === $raw_id) {
					$target_mirror = $item;
					break;
				}
			}
		}
		if ($target_mirror === null) {
			$_SESSION["gm_error_msg"] = _("Mirror not found or permission denied.");
			header("Location: /list/backup/github/", true, 303);
			exit();
		}
		$slug_raw = (string) ($target_mirror["slug"] ?: basename((string) ($target_mirror["dest_path"] ?? $raw_id)));
		$safe_name = preg_replace('/[^A-Za-z0-9._-]+/', '-', str_replace("/", "-", $slug_raw));
		$safe_name = trim((string) $safe_name, ".-");
		if ($safe_name === "") {
			$safe_name = "mirror-" . $raw_id;
		}
		$filename = $safe_name . "-" . gmdate("Ymd") . ".zip";

		$cmd = ["/usr/bin/sudo", "/usr/local/hestia/bin/v-github-mirror-ctl"];
		if ($gm_is_impersonating) {
			$cmd[] = "--impersonated";
		}
		array_push($cmd, "export", "--actor", $gm_actor, "--id", $raw_id);
		$descriptors = [0 => ["pipe", "r"], 1 => ["pipe", "w"], 2 => ["pipe", "w"]];
		$proc = proc_open($cmd, $descriptors, $pipes);
		if (!is_resource($proc)) {
			$_SESSION["gm_error_msg"] = _("Failed to start archive export.");
			header("Location: /list/backup/github/", true, 303);
			exit();
		}
		fclose($pipes[0]);
		$first = "";
		while (!feof($pipes[1]) && strlen($first) === 0) {
			$chunk = fread($pipes[1], 65536);
			if ($chunk === false) {
				break;
			}
			$first = $chunk;
		}
		if ($first === "") {
			$err_msg = trim((string) stream_get_contents($pipes[2]));
			fclose($pipes[1]);
			fclose($pipes[2]);
			proc_close($proc);
			$_SESSION["gm_error_msg"] = gm_safe_error_msg($err_msg, _("Unable to export mirror archive."));
			header("Location: /list/backup/github/", true, 303);
			exit();
		}
		while (ob_get_level() > 0) {
			ob_end_clean();
		}
		@set_time_limit(0);
		header("Content-Type: application/zip");
		header("X-Content-Type-Options: nosniff");
		header('Content-Disposition: attachment; filename="' . $filename . '"');
		echo $first;
		flush();
		while (!feof($pipes[1])) {
			$buf = fread($pipes[1], 65536);
			if ($buf === false) {
				break;
			}
			if ($buf !== "") {
				echo $buf;
				flush();
			}
		}
		fclose($pipes[1]);
		fclose($pipes[2]);
		proc_close($proc);
		exit();
	}

	if ($ajax_mode === "logs") {
		if (!gm_valid_csrf(is_string($_GET["token"] ?? null) ? $_GET["token"] : null)) {
			http_response_code(403);
			header("Content-Type: application/json; charset=UTF-8");
			echo json_encode(["lines" => [], "error" => "Invalid CSRF token"]);
			exit();
		}
		$is_download = !empty($_GET["download"]) && $_GET["download"] === "1";
		if ($gm_is_read_only) {
			http_response_code(403);
			if ($is_download) {
				header("Content-Type: text/plain; charset=UTF-8");
				echo "Action not allowed in read-only mode\n";
			} else {
				header("Content-Type: application/json; charset=UTF-8");
				echo json_encode(["lines" => [], "error" => "Action not allowed in read-only mode"]);
			}
			exit();
		}
		if (!gm_expected_context_ok($_GET)) {
			if ($is_download) {
				$_SESSION["gm_error_msg"] = _("Session account changed. Reload the page and try again.");
				header("Location: /list/backup/github/", true, 303);
			} else {
				http_response_code(409);
				header("Content-Type: application/json; charset=UTF-8");
				echo json_encode(["lines" => [], "error" => _("Session account changed. Reload the page and try again.")]);
			}
			exit();
		}
		$raw_id = (!empty($_GET["id"]) && is_string($_GET["id"])) ? trim($_GET["id"]) : "";
		if ($raw_id !== "" && preg_match('/^[a-fA-F0-9]{6,32}$/', $raw_id) !== 1) {
			http_response_code(400);
			if ($is_download) {
				header("Content-Type: text/plain; charset=UTF-8");
				echo "Invalid mirror ID.\n";
			} else {
				header("Content-Type: application/json; charset=UTF-8");
				echo json_encode(["lines" => [], "error" => "Invalid mirror ID"]);
			}
			exit();
		}
		$args = ["logs", "--actor", $gm_actor, "--view-user", $gm_view_user, "--lines", $is_download ? "1000" : "200"];
		if ($raw_id !== "") {
			$args[] = "--id";
			$args[] = $raw_id;
		}
		$res = gm_run_ctl($args);
		if ($is_download) {
			if ($res["rc"] !== 0) {
				http_response_code(400);
				header("Content-Type: text/plain; charset=UTF-8");
				echo gm_safe_error_msg($res["stderr"], "Failed to load logs") . "\n";
				exit();
			}
			$decoded_logs = json_decode($res["stdout"], true);
			if (!is_array($decoded_logs) || !is_array($decoded_logs["lines"] ?? null)) {
				http_response_code(500);
				header("Content-Type: text/plain; charset=UTF-8");
				echo gm_safe_error_msg($res["stderr"], "Failed to parse logs") . "\n";
				exit();
			}
			$log_lines = $decoded_logs["lines"];
			$safe_id = $raw_id !== "" ? "-" . $raw_id : "";
			$filename = "github-mirror-logs" . $safe_id . "-" . gmdate("Ymd") . ".log";
			header("Content-Type: text/plain; charset=UTF-8");
			header('Content-Disposition: attachment; filename="' . $filename . '"');
			echo implode("\n", array_map("strval", $log_lines)) . "\n";
			exit();
		}
		header("Content-Type: application/json; charset=UTF-8");
		if ($res["rc"] !== 0) {
			http_response_code(400);
			echo json_encode(["lines" => [], "error" => gm_safe_error_msg($res["stderr"], "Failed to load logs")]);
			exit();
		}
		$decoded_logs = json_decode($res["stdout"], true);
		if (!is_array($decoded_logs)) {
			http_response_code(500);
			echo json_encode(["lines" => [], "error" => gm_safe_error_msg($res["stderr"], "Failed to parse logs")]);
			exit();
		}
		echo $res["stdout"];
		exit();
	}

	header("Content-Type: application/json; charset=UTF-8");

	if ($ajax_mode === "status") {
		if (!gm_valid_csrf(is_string($_GET["token"] ?? null) ? $_GET["token"] : null)) {
			http_response_code(403);
			echo json_encode(["error" => "Invalid CSRF token"]);
			exit();
		}
		if (!gm_expected_context_ok($_GET)) {
			http_response_code(409);
			echo json_encode(["error" => _("Session account changed. Reload the page and try again.")]);
			exit();
		}
		$res = gm_run_ctl(["list", "--json", "--actor", $gm_actor, "--view-user", $gm_view_user]);
		if ($res["rc"] !== 0) {
			http_response_code(500);
			echo json_encode(["error" => gm_safe_error_msg($res["stderr"], "Failed to load mirror status")]);
			exit();
		}
		echo $res["stdout"];
		exit();
	}

	if ($ajax_mode === "repos") {
		if (!gm_valid_csrf(is_string($_GET["token"] ?? null) ? $_GET["token"] : null)) {
			http_response_code(403);
			echo json_encode(["configured" => false, "repos" => [], "error" => "Invalid CSRF token"]);
			exit();
		}
		if ($gm_is_read_only) {
			http_response_code(403);
			echo json_encode(["configured" => false, "repos" => [], "error" => "Action not allowed in read-only mode"]);
			exit();
		}
		if (!gm_expected_context_ok($_GET)) {
			http_response_code(409);
			echo json_encode(["configured" => false, "repos" => [], "error" => _("Session account changed. Reload the page and try again.")]);
			exit();
		}
		$args = ["repos", "--json", "--actor", $gm_actor];
		if (isset($_GET["profile"]) && is_string($_GET["profile"])) {
			$req_prof = gm_sanitize_profile($_GET["profile"], true);
			if ($req_prof === null) {
				http_response_code(400);
				echo json_encode(["configured" => false, "repos" => [], "error" => "Invalid GitHub connection profile ID."]);
				exit();
			}
			$args[] = "--profile";
			$args[] = $req_prof;
		}
		if (!empty($_GET["refresh"]) && $_GET["refresh"] === "1") {
			$args[] = "--refresh";
		}
		$res = gm_run_ctl($args);
		if ($res["rc"] !== 0) {
			http_response_code(400);
			echo json_encode(["configured" => false, "repos" => [], "error" => gm_safe_error_msg($res["stderr"], "Failed to fetch GitHub repositories")]);
			exit();
		}
		echo $res["stdout"];
		exit();
	}

	http_response_code(400);
	echo json_encode(["error" => "Unknown ajax endpoint"]);
	exit();
}

function gm_resolve_schedule_post(string $raw, string $prefix): string {
	$v = strtolower(trim($raw));
	if ($v === "custom") {
		$fields = [];
		foreach (["min", "hour", "dom", "mon", "dow"] as $part) {
			$val = trim((string) ($_POST[$prefix . "_" . $part] ?? "*"));
			$fields[] = $val !== "" ? $val : "*";
		}
		return "cron:" . implode("_", $fields);
	}
	return $v;
}

// POST action handler (CSRF protected + PRG redirect)
if ($_SERVER["REQUEST_METHOD"] === "POST") {
	if (!gm_valid_csrf(is_string($_POST["token"] ?? null) ? $_POST["token"] : null)) {
		http_response_code(403);
		exit("Invalid CSRF token");
	}
	if ($gm_is_read_only) {
		http_response_code(403);
		exit("Action not allowed in read-only mode");
	}

	$action = is_string($_POST["action"] ?? null) ? $_POST["action"] : "";
	$redirect_url = "/list/backup/github/";

	if ($action === "") {
		header("Location: " . $redirect_url, true, 303);
		exit();
	}

	$requires_scope_check = in_array($action, ["token_set", "token_clear", "token_test"], true);
	if (!gm_expected_context_ok($_POST, $requires_scope_check)) {
		$_SESSION["gm_error_msg"] = _("Session account changed. Reload the page and try again.");
		header("Location: " . $redirect_url, true, 303);
		exit();
	}

	if ($action === "add" || $action === "edit") {
		$target_user = $gm_is_effective_admin
			? trim((string) ($_POST["target_user"] ?? $gm_actor))
			: $gm_actor;
		$repo_url = trim((string) ($_POST["repo_url"] ?? ""));
		$branch = trim((string) ($_POST["branch"] ?? "main"));
		$dest_slug = trim((string) ($_POST["dest_slug"] ?? ""));
		$retention = trim((string) ($_POST["retention_mode"] ?? "overwrite"));
		$ret_count = trim((string) ($_POST["retention_count"] ?? "1"));
		$schedule = gm_resolve_schedule_post(trim((string) ($_POST["schedule"] ?? "inherit")), "cron");

		$dest_path = "git/" . $dest_slug;

		if ($action === "add") {
			$profile = gm_sanitize_profile(is_string($_POST["profile"] ?? null) ? $_POST["profile"] : "default");
			if ($profile === null) {
				$_SESSION["gm_error_msg"] = _("Invalid GitHub connection profile ID.");
				header("Location: " . $redirect_url, true, 303);
				exit();
			}
			$repo_id_post = trim((string) ($_POST["repo_id"] ?? ""));
			$add_args = [
				"add",
				"--actor", $gm_actor,
				"--user", $target_user,
				"--repo", $repo_url,
				"--branch", $branch,
				"--dest", $dest_path,
				"--profile", $profile,
				"--retention", $retention,
				"--retention-count", $ret_count,
				"--schedule", $schedule,
			];
			if (preg_match('/^[0-9]{1,20}$/', $repo_id_post) === 1) {
				$add_args[] = "--repo-id";
				$add_args[] = $repo_id_post;
			}
			$res = gm_run_ctl($add_args);
			if ($res["rc"] === 0) {
				$_SESSION["ok_msg"] = _("Repository added to GitHub Mirrors.");
			} else {
				$_SESSION["gm_error_msg"] = gm_safe_error_msg($res["stderr"], _("Failed to add repository."));
			}
		} else {
			$mirror_id = trim((string) ($_POST["mirror_id"] ?? ""));
			$edit_args = [
				"edit",
				"--actor", $gm_actor,
				"--id", $mirror_id,
				"--repo", $repo_url,
				"--branch", $branch,
				"--dest", $dest_path,
				"--retention", $retention,
				"--retention-count", $ret_count,
				"--schedule", $schedule,
			];
			if (isset($_POST["profile"])) {
				$edit_profile = gm_sanitize_profile(is_string($_POST["profile"]) ? $_POST["profile"] : null);
				if ($edit_profile === null) {
					$_SESSION["gm_error_msg"] = _("Invalid GitHub connection profile ID.");
					header("Location: " . $redirect_url, true, 303);
					exit();
				}
				$edit_args[] = "--profile";
				$edit_args[] = $edit_profile;
			}
			$res = gm_run_ctl($edit_args);
			if ($res["rc"] === 0) {
				$_SESSION["ok_msg"] = _("Mirror updated successfully.");
			} else {
				$_SESSION["gm_error_msg"] = gm_safe_error_msg($res["stderr"], _("Failed to update mirror."));
			}
		}
		header("Location: " . $redirect_url, true, 303);
		exit();
	}

	if ($action === "delete") {
		$mirror_id = trim((string) ($_POST["mirror_id"] ?? ""));
		$purge_files = !empty($_POST["purge_files"]) && $_POST["purge_files"] === "1";
		$args = ["delete", "--actor", $gm_actor, "--id", $mirror_id];
		if ($purge_files) {
			$args[] = "--purge-files";
		}
		$res = gm_run_ctl($args);
		if ($res["rc"] === 0) {
			$_SESSION["ok_msg"] = $purge_files
				? _("Mirror removed and local archive files deleted.")
				: _("Mirror removed (local archive files kept on disk).");
		} else {
			$_SESSION["gm_error_msg"] = gm_safe_error_msg($res["stderr"], _("Failed to remove mirror."));
		}
		header("Location: " . $redirect_url, true, 303);
		exit();
	}

	if ($action === "sync") {
		$mirror_id = trim((string) ($_POST["mirror_id"] ?? ""));
		$res = gm_run_ctl(["sync", "--actor", $gm_actor, "--id", $mirror_id, "--async"]);
		if ($res["rc"] === 0) {
			$_SESSION["ok_msg"] = _("Repository sync started in background.");
		} else {
			$_SESSION["gm_error_msg"] = gm_safe_error_msg($res["stderr"], _("Failed to start sync."));
		}
		header("Location: " . $redirect_url, true, 303);
		exit();
	}

	if ($action === "sync_all") {
		$res = gm_run_ctl(["sync", "--actor", $gm_actor, "--all", "--async"]);
		if ($res["rc"] === 0) {
			$_SESSION["ok_msg"] = _("Mirror batch sync started in background.");
		} else {
			$_SESSION["gm_error_msg"] = gm_safe_error_msg($res["stderr"], _("Failed to start batch sync."));
		}
		header("Location: " . $redirect_url, true, 303);
		exit();
	}

	if ($action === "audit") {
		$res = gm_run_ctl(["audit", "--json", "--actor", $gm_actor]);
		if ($res["rc"] === 0) {
			$decoded = json_decode($res["stdout"], true);
			if (!is_array($decoded) || !is_array($decoded["warnings"] ?? null)) {
				$_SESSION["gm_error_msg"] = gm_safe_error_msg($res["stderr"], _("Failed to parse GitHub drift audit output."));
			} else {
				$warns = $decoded["warnings"];
				if (count($warns) === 0) {
					$_SESSION["ok_msg"] = _("GitHub drift audit passed with 0 warnings.");
				} else {
					$audit_summary = sprintf(_("GitHub drift audit found %d warning(s): %s"), count($warns), implode(" | ", array_slice($warns, 0, 3)));
					$_SESSION["gm_error_msg"] = gm_safe_error_msg($audit_summary, _("GitHub drift audit found warnings."));
				}
			}
		} else {
			$_SESSION["gm_error_msg"] = gm_safe_error_msg($res["stderr"], _("Failed to run GitHub drift audit."));
		}
		header("Location: " . $redirect_url, true, 303);
		exit();
	}

	if ($action === "token_set") {
		$scope = trim((string) ($_POST["scope"] ?? ""));
		$profile = gm_sanitize_profile(is_string($_POST["profile"] ?? null) ? $_POST["profile"] : "default");
		if ($profile === null) {
			$_SESSION["gm_error_msg"] = _("Invalid GitHub connection profile ID.");
			header("Location: " . $redirect_url, true, 303);
			exit();
		}
		$label = trim((string) ($_POST["label"] ?? ""));
		$pat = (string) ($_POST["pat"] ?? "");
		$args = ["token-set", "--actor", $gm_actor, "--scope", $scope, "--profile", $profile];
		if (!empty($_POST["create_only"]) && $_POST["create_only"] === "1") {
			$args[] = "--create-only";
		}
		if ($label !== "") {
			$args[] = "--label";
			$args[] = $label;
		}
		$res = gm_run_ctl($args, $pat);
		if ($res["rc"] === 0) {
			$_SESSION["ok_msg"] = _("GitHub token encrypted and saved in vault.");
		} else {
			$_SESSION["gm_error_msg"] = gm_safe_error_msg($res["stderr"], _("Failed to save GitHub token."));
		}
		header("Location: " . $redirect_url, true, 303);
		exit();
	}

	if ($action === "ssh_key_set") {
		if (!$gm_is_effective_admin) {
			http_response_code(403);
			exit("Permission denied");
		}
		$profile = gm_sanitize_profile(is_string($_POST["profile"] ?? null) ? $_POST["profile"] : "default");
		if ($profile === null) {
			$_SESSION["gm_error_msg"] = _("Invalid GitHub connection profile ID.");
			header("Location: " . $redirect_url, true, 303);
			exit();
		}
		$label = trim((string) ($_POST["label"] ?? ""));
		$ssh_key = (string) ($_POST["ssh_key"] ?? "");
		$args = ["ssh-key-set", "--actor", $gm_actor, "--scope", "admin", "--profile", $profile];
		if ($label !== "") {
			$args[] = "--label";
			$args[] = $label;
		}
		$res = gm_run_ctl($args, $ssh_key);
		if ($res["rc"] === 0) {
			$_SESSION["ok_msg"] = _("Admin SSH deploy key encrypted and saved in vault.");
		} else {
			$_SESSION["gm_error_msg"] = gm_safe_error_msg($res["stderr"], _("Failed to save SSH deploy key."));
		}
		header("Location: " . $redirect_url, true, 303);
		exit();
	}

	if ($action === "token_test") {
		$scope = trim((string) ($_POST["scope"] ?? ""));
		$profile = gm_sanitize_profile(is_string($_POST["profile"] ?? null) ? $_POST["profile"] : "default");
		if ($profile === null) {
			$_SESSION["gm_error_msg"] = _("Invalid GitHub connection profile ID.");
			header("Location: " . $redirect_url, true, 303);
			exit();
		}
		$res = gm_run_ctl(["token-test", "--actor", $gm_actor, "--scope", $scope, "--profile", $profile]);
		if ($res["rc"] === 0) {
			$decoded = json_decode($res["stdout"], true);
			if (!empty($decoded["valid"])) {
				$login = $decoded["login"] ?? "";
				$exp = $decoded["expires_at"] ?? "";
				$msg = $login !== "" ? sprintf(_("Token valid (GitHub user: %s)."), $login) : _("Token valid.");
				if ($exp !== "") {
					$msg .= " " . sprintf(_("Expires: %s"), $exp);
				}
				$_SESSION["ok_msg"] = $msg;
			} else {
				$_SESSION["gm_error_msg"] = gm_safe_error_msg((string) ($decoded["error"] ?? ""), _("Token verification failed."));
			}
		} else {
			$_SESSION["gm_error_msg"] = gm_safe_error_msg($res["stderr"], _("Failed to test token."));
		}
		header("Location: " . $redirect_url, true, 303);
		exit();
	}

	if ($action === "token_clear") {
		$scope = trim((string) ($_POST["scope"] ?? ""));
		$profile = gm_sanitize_profile(is_string($_POST["profile"] ?? null) ? $_POST["profile"] : "default");
		if ($profile === null) {
			$_SESSION["gm_error_msg"] = _("Invalid GitHub connection profile ID.");
			header("Location: " . $redirect_url, true, 303);
			exit();
		}
		$field = trim((string) ($_POST["field"] ?? "all"));
		$res = gm_run_ctl(["token-clear", "--actor", $gm_actor, "--scope", $scope, "--profile", $profile, "--field", $field]);
		if ($res["rc"] === 0) {
			$_SESSION["ok_msg"] = _("Vault credential cleared.");
		} else {
			$_SESSION["gm_error_msg"] = gm_safe_error_msg($res["stderr"], _("Failed to clear credential."));
		}
		header("Location: " . $redirect_url, true, 303);
		exit();
	}

	if ($action === "vault_migrate") {
		if (!$gm_is_effective_admin) {
			http_response_code(403);
			exit("Permission denied");
		}
		$res = gm_run_ctl(["vault-migrate", "--actor", $gm_actor]);
		if ($res["rc"] === 0) {
			$_SESSION["ok_msg"] = _("Legacy plaintext token encrypted into the vault.");
		} else {
			$_SESSION["gm_error_msg"] = gm_safe_error_msg($res["stderr"], _("Failed to migrate legacy token."));
		}
		header("Location: " . $redirect_url, true, 303);
		exit();
	}

	if ($action === "prefs_set") {
		$panel_bell = strtolower(trim((string) ($_POST["panel_bell"] ?? "all")));
		if (!in_array($panel_bell, ["all", "errors", "off"], true)) {
			$_SESSION["gm_error_msg"] = _("Invalid panel bell notification mode.");
		} else {
			$res = gm_run_ctl(["prefs-set", "--actor", $gm_actor, "--panel-bell", $panel_bell]);
			if ($res["rc"] === 0) {
				$_SESSION["ok_msg"] = _("Panel notification preference updated.");
			} else {
				$_SESSION["gm_error_msg"] = gm_safe_error_msg($res["stderr"], _("Failed to save panel notification preference."));
			}
		}
		header("Location: " . $redirect_url, true, 303);
		exit();
	}

	if ($action === "settings_set") {
		if (!$gm_is_effective_admin) {
			http_response_code(403);
			exit("Permission denied");
		}
		$panel_sched = strtolower(trim((string) ($_POST["panel_notify_scheduled"] ?? "warnings")));
		if (!in_array($panel_sched, ["off", "errors", "warnings", "all"], true)) {
			$panel_sched = "warnings";
		}
		$args = [
			"settings-set",
			"--actor", $gm_actor,
			"--default-schedule", gm_resolve_schedule_post(trim((string) ($_POST["default_schedule"] ?? "daily")), "default_cron"),
			"--notify-on-success", !empty($_POST["notify_on_success"]) ? "true" : "false",
			"--notify-on-warnings", !empty($_POST["notify_on_warnings"]) ? "true" : "false",
			"--panel-notify-scheduled", $panel_sched,
			"--github-api-audit", !empty($_POST["github_api_audit"]) ? "true" : "false",
			"--audit-unmirrored", !empty($_POST["audit_unmirrored_org_repos"]) ? "true" : "false",
			"--audit-ignore-repos", trim((string) ($_POST["audit_ignore_repos"] ?? "")),
			"--token-expiry-warn-days", trim((string) ($_POST["token_expiry_warn_days"] ?? "14")),
			"--allow-user-mirrors", !empty($_POST["allow_user_mirrors"]) ? "true" : "false",
			"--max-user-mirrors", trim((string) ($_POST["max_user_mirrors"] ?? "10")),
			"--max-user-accounts", trim((string) ($_POST["max_user_accounts"] ?? "3")),
		];
		$uq_users = is_array($_POST["uq_user"] ?? null) ? $_POST["uq_user"] : [];
		$uq_mirrors = is_array($_POST["uq_mirrors"] ?? null) ? $_POST["uq_mirrors"] : [];
		$uq_accounts = is_array($_POST["uq_accounts"] ?? null) ? $_POST["uq_accounts"] : [];
		$uq_count = count($uq_users);
		if ($uq_count > 2000) {
			$_SESSION["gm_error_msg"] = _("Too many user quota overrides submitted (maximum 2000).");
			header("Location: " . $redirect_url, true, 303);
			exit();
		}
		$uq_map = [];
		for ($qi = 0; $qi < $uq_count; $qi++) {
			$qu = trim((string) ($uq_users[$qi] ?? ""));
			$qm_raw = trim((string) ($uq_mirrors[$qi] ?? ""));
			$qa_raw = trim((string) ($uq_accounts[$qi] ?? ""));
			if ($qu === "" && $qm_raw === "" && $qa_raw === "") {
				continue;
			}
			if (preg_match('/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/', $qu) !== 1 || str_contains($qu, "..")) {
				$_SESSION["gm_error_msg"] = _("Invalid username in per-user quota overrides.");
				header("Location: " . $redirect_url, true, 303);
				exit();
			}
			if (isset($uq_map[$qu])) {
				$_SESSION["gm_error_msg"] = sprintf(_("Duplicate user quota override for '%s'."), $qu);
				header("Location: " . $redirect_url, true, 303);
				exit();
			}
			if ($qm_raw !== "" && (!ctype_digit($qm_raw) || (int) $qm_raw < 1 || (int) $qm_raw > 500)) {
				$_SESSION["gm_error_msg"] = sprintf(_("Invalid Max Mirrors value for '%s' (must be 1..500 or blank)."), $qu);
				header("Location: " . $redirect_url, true, 303);
				exit();
			}
			if ($qa_raw !== "" && (!ctype_digit($qa_raw) || (int) $qa_raw < 1 || (int) $qa_raw > 20)) {
				$_SESSION["gm_error_msg"] = sprintf(_("Invalid Max Accounts value for '%s' (must be 1..20 or blank)."), $qu);
				header("Location: " . $redirect_url, true, 303);
				exit();
			}
			$qm = $qm_raw !== "" ? (int) $qm_raw : null;
			$qa = $qa_raw !== "" ? (int) $qa_raw : null;
			if ($qm === null && $qa === null) {
				$_SESSION["gm_error_msg"] = sprintf(_("Specify at least one quota limit (Max Mirrors or Max Accounts) for '%s'."), $qu);
				header("Location: " . $redirect_url, true, 303);
				exit();
			}
			$uq_map[$qu] = ["max_mirrors" => $qm, "max_accounts" => $qa];
		}
		$args[] = "--user-quotas-json";
		$args[] = json_encode($uq_map ?: new \stdClass());
		if (isset($_POST["user_allowed_schedules"]) && is_array($_POST["user_allowed_schedules"]) && count($_POST["user_allowed_schedules"]) > 0) {
			$args[] = "--user-allowed-schedules";
			$args[] = implode(",", array_map("strval", $_POST["user_allowed_schedules"]));
		}
		$res = gm_run_ctl($args);
		if ($res["rc"] === 0) {
			$_SESSION["ok_msg"] = _("GitHub Mirror settings saved.");
		} else {
			$_SESSION["gm_error_msg"] = gm_safe_error_msg($res["stderr"], _("Failed to save settings."));
		}
		header("Location: " . $redirect_url, true, 303);
		exit();
	}

	if ($action === "bulk_sync") {
		$selected_ids = is_array($_POST["mirror"] ?? null) ? $_POST["mirror"] : [];
		$selected_ids = array_values(array_unique(array_filter(array_map(function ($v) {
			return trim((string) $v);
		}, $selected_ids), function ($v) {
			return preg_match('/^[a-fA-F0-9]{6,32}$/', $v) === 1;
		})));
		if (count($selected_ids) === 0) {
			$_SESSION["gm_error_msg"] = _("No mirrors selected.");
		} else {
			$res = gm_run_ctl(["sync", "--actor", $gm_actor, "--id", implode(",", $selected_ids), "--async"]);
			if ($res["rc"] === 0) {
				$decoded = json_decode($res["stdout"], true);
				$started = (is_array($decoded) && isset($decoded["count"])) ? (int) $decoded["count"] : count($selected_ids);
				$_SESSION["ok_msg"] = sprintf(_("Started background sync for %d mirror(s)."), $started);
			} else {
				$_SESSION["gm_error_msg"] = gm_safe_error_msg($res["stderr"], _("Failed to start sync."));
			}
		}
		header("Location: " . $redirect_url, true, 303);
		exit();
	}

	if ($action === "bulk_delete") {
		$selected_ids = is_array($_POST["mirror"] ?? null) ? $_POST["mirror"] : [];
		$selected_ids = array_values(array_unique(array_filter(array_map(function ($v) {
			return trim((string) $v);
		}, $selected_ids), function ($v) {
			return preg_match('/^[a-fA-F0-9]{6,32}$/', $v) === 1;
		})));
		$purge_files = !empty($_POST["purge_files"]) && $_POST["purge_files"] === "1";
		if (count($selected_ids) === 0) {
			$_SESSION["gm_error_msg"] = _("No mirrors selected.");
		} else {
			$deleted = 0;
			$denied = 0;
			$last_err = "";
			foreach ($selected_ids as $mid) {
				$del_args = ["delete", "--actor", $gm_actor, "--id", $mid];
				if ($purge_files) {
					$del_args[] = "--purge-files";
				}
				$res = gm_run_ctl($del_args);
				if ($res["rc"] === 0) {
					$deleted++;
				} else {
					$denied++;
					$last_err = $res["stderr"] ?: $last_err;
				}
			}
			if ($deleted > 0) {
				$_SESSION["ok_msg"] = $purge_files
					? sprintf(_("Removed %d mirror(s) and deleted local archive files."), $deleted)
					: sprintf(_("Removed %d mirror(s) (local archive files kept on disk)."), $deleted);
			}
			if ($denied > 0) {
				$fallback = sprintf(_("Skipped %d mirror(s) due to permissions."), $denied);
				$_SESSION["gm_error_msg"] = gm_safe_error_msg($last_err, $fallback);
			}
		}
		header("Location: " . $redirect_url, true, 303);
		exit();
	}

	$_SESSION["gm_error_msg"] = _("Unknown action.");
	header("Location: " . $redirect_url, true, 303);
	exit();
}

// Initial page load
$gm_list_res = gm_run_ctl(["list", "--json", "--actor", $gm_actor, "--view-user", $gm_view_user]);
$gm_payload = json_decode($gm_list_res["stdout"], true);
if ($gm_list_res["rc"] !== 0 || !is_array($gm_payload)) {
	$gm_payload = [
		"actor" => $gm_actor,
		"is_admin" => $gm_is_effective_admin,
		"view_user" => $gm_view_user,
		"settings" => [
			"default_schedule" => "daily",
			"panel_notify_scheduled" => "warnings",
			"allow_user_mirrors" => true,
			"max_user_mirrors" => 10,
			"user_allowed_schedules" => ["daily", "weekly", "manual"],
		],
		"user_prefs" => ["panel_bell" => "all"],
		"vault" => ["active" => ["configured" => false]],
		"mirrors" => [],
		"summary" => ["total" => 0, "ok" => 0, "warning" => 0, "error" => 0, "syncing" => 0, "pending" => 0, "disk_bytes" => 0],
	];
	$_SESSION["gm_error_msg"] = gm_safe_error_msg((string) ($gm_list_res["stderr"] ?? ""), _("Failed to load GitHub Mirror data."));
} elseif (!$gm_is_effective_admin) {
	$gm_payload["is_admin"] = false;
}

if (!empty($_GET["q"]) && is_string($_GET["q"]) && trim($_GET["q"]) !== "") {
	$gm_q = trim($_GET["q"]);
	$gm_payload["mirrors"] = array_values(array_filter(
		$gm_payload["mirrors"] ?? [],
		function ($m) use ($gm_q) {
			$haystack = implode(" ", [
				(string) ($m["slug"] ?? ""),
				(string) ($m["repo_url"] ?? ""),
				(string) ($m["user"] ?? ""),
				(string) ($m["dest_path"] ?? ""),
				(string) ($m["branch"] ?? ""),
				(string) ($m["status"] ?? ""),
				(string) ($m["github_profile"] ?? ""),
				(string) ($m["github_profile_label"] ?? ""),
			]);
			return stripos($haystack, $gm_q) !== false;
		}
	));
}

$gm_users = [];

if ($gm_is_effective_admin && !empty($gm_payload["is_admin"])) {
	exec(HESTIA_CMD . "v-list-users json", $u_out, $u_rc);
	$u_json = json_decode(implode("", $u_out), true);
	unset($u_out);
	if (is_array($u_json)) {
		$gm_users = array_keys($u_json);
		sort($gm_users, SORT_NATURAL | SORT_FLAG_CASE);
	}
} else {
	$gm_users = [$gm_actor];
}

$gm_selected_account = "";
if ($gm_is_effective_admin && !empty($_GET["account"]) && is_string($_GET["account"])) {
	$raw_acc = trim($_GET["account"]);
	if (preg_match('/^[A-Za-z0-9._-]{1,64}$/', $raw_acc) === 1) {
		$gm_selected_account = $raw_acc;
	}
}

$gm_page_data = [
	"payload" => $gm_payload,
	"users" => $gm_users,
	"isEffectiveAdmin" => $gm_is_effective_admin,
	"readOnly" => $gm_is_read_only,
	"selectedAccount" => $gm_selected_account,
];

render_page($user, $TAB, "list_backup_github");

$_SESSION["back"] = $_SERVER["REQUEST_URI"];
