# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).


## [0.11.1] - 2026-08-10
### Fixed
- Gunicorn now uses `gthread` workers with an explicit 60s timeout instead of the sync-worker default. This prevents idle keep-alive connections (e.g. a dashboard left open in a browser tab) from being misidentified as hung workers and killed with `WORKER TIMEOUT`.

## [0.11.0] - 2026-05-10
### Changed
- Webapp now runs under Gunicorn (2 workers) instead of the Flask development server.

## [0.10.0] - 2026-05-10
### Added
- `OFFLINE_THRESHOLD` env var (default: 3) to control how many consecutive missed scans are required before a host is marked offline.

### Fixed
- Hosts no longer flap to offline status due to intermittent ARP resolution failures during a single scan cycle. A host must be absent for `OFFLINE_THRESHOLD` consecutive scans before its status changes.

## [0.9.0] - 2026-05-10
### Fixed
- Host, changelog, and port writes in `process_scan()` are now committed as a single atomic transaction; partial failures roll back cleanly.
- Removed dead `HostHistory` model and `save_host_history()` function that were never used.
- Hosts sort in `/hosts` no longer crashes on malformed IP addresses.
- Login route uses `request.form.get()` to avoid `KeyError` on malformed POST requests.

## [0.8.0] - 2026-05-10
### Added
- CSRF protection on all POST forms (login, edit host, delete host) via Flask-WTF.

### Fixed
- Scanner no longer crashes on nmap failure: subprocess errors and non-zero exit codes are logged and the cycle continues.
- Safe XML element access for `<status>` and `<state>` prevents `AttributeError` on unexpected nmap output.
- Scan XML file is now always cleaned up via `finally`, even when `process_scan()` fails.
- Unhandled exceptions in the main scan loop are caught and logged so the scanner daemon keeps running.

## [0.7.0] - 2025-06-24
### Fixed

- Mark active hosts from ping scan as 'online' even if not rescanned
- Turned off DEBUG mode in the Flask Web App.

## [0.6.0] - 2025-06-23
### Changed

- The banner/product of each scanned port/service was added to the host details screen.

## [0.5.0] - 2025-06-23
### Fixed
- Ensure hosts with changed IPs are re-scanned and updated in the database.

## [0.4.0] - 2025-06-23
### Added
- Added LICENSE file.
- Pre-commit was set up with some basic rules.

### Changed
- Minor issues were fixed to comply with flake, PEP8, etc.

## [0.3.0] - 2025-06-19
### Added
- `status` field to track host online/offline in real-time.
- Host details view with full change history.
- Footer and navigation enhancements with icons.

### Changed
- Replaced all `print()` statements with proper `logging`.
- Updated authentication to require login for all views.
- Compact login form UI.

### Fixed
- Circular import issue during app init.
- Hosts incorrectly marked as offline due to missing status update.

## [0.2.0] - 2025-06-17
### Added
- Initial web UI using Flask and Bootstrap 5.
- Persistent scan history and open port tracking.
- SQLite storage of host metadata and scan results.
- Login system with hardcoded users.

## [0.1.0] - 2025-06-15
### Added
- First working version of Nmap-based scanner.
- Parsing of MAC/IP/Hostname/Vendor/OS/Ports from XML.
