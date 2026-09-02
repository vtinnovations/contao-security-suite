<?php

/*
 * Contao Security Suite
 *
 * Package: vtinnovations/contao-security-suite
 * Copyright: V&T Innovations Team
 * Licence: proprietary
 * Website: https://www.v-t.one
 */

// The single "Settings → Security Suite" entry point. It opens the dashboard;
// the label is intentionally "Security Suite" (not "Dashboard") because this is
// the whole suite's entry in Contao's left navigation. The in-suite tab caption
// for this screen ("Dashboard") comes from MSC.securitySuite.tabs instead.
$GLOBALS['TL_LANG']['MOD']['security_suite_dashboard'] = ['Security Suite', 'Security monitoring, auditing and hardening for this Contao installation.'];
$GLOBALS['TL_LANG']['MOD']['security_suite_issues'] = ['Security Issues', 'Prioritised findings that need attention.'];
$GLOBALS['TL_LANG']['MOD']['security_suite_events'] = ['Events', 'Recorded security events and suspicious behaviour.'];
$GLOBALS['TL_LANG']['MOD']['security_suite_login'] = ['Login Security', 'Backend authentication activity and attack intelligence.'];
$GLOBALS['TL_LANG']['MOD']['security_suite_csp'] = ['CSP', 'Content Security Policy status and violation analysis.'];
$GLOBALS['TL_LANG']['MOD']['security_suite_headers'] = ['HTTP Headers', 'Security headers, HTTPS and TLS audit.'];
$GLOBALS['TL_LANG']['MOD']['security_suite_users'] = ['Users & Access', 'Administrator privilege, 2FA and account security audit.'];
$GLOBALS['TL_LANG']['MOD']['security_suite_files'] = ['Files', 'File integrity, upload and filesystem permission checks.'];
$GLOBALS['TL_LANG']['MOD']['security_suite_extensions'] = ['Extensions', 'Dependency vulnerabilities and extension risk analysis.'];
$GLOBALS['TL_LANG']['MOD']['security_suite_system'] = ['System', 'Contao, server and environment security configuration.'];
$GLOBALS['TL_LANG']['MOD']['security_suite_reports'] = ['Reports', 'Security reports and compliance-oriented evidence.'];
$GLOBALS['TL_LANG']['MOD']['security_suite_settings'] = ['Settings', 'Security Suite configuration and data retention.'];
