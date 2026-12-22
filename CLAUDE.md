# Repository Guidelines

Custom Fedora-based OS image for Interligent Kommunizieren GmbH, built on Universal Blue (Bluefin-DX). This project follows the `bootc` and `ostree` patterns for immutable infrastructure.

## Project Structure & Module Organization

- **`./Containerfile`**: Multi-stage build that uses a bind mount to execute build scripts without polluting the final image.
- **`./build_files/`**: Contains the core logic and assets for image customization.
    - **`build.sh`**: The main execution script during build. It handles package installation, CA trust integration, VPN configuration, and system branding.
    - **`certs/`**: VPN and TLS certificates.
- **`./system_files/`**: Static configuration files (e.g., systemd units, presets, tmpfiles) that are layered into the image.
    - **`usr/libexec/ik-os/install-lansweeper`**: `ujust install-lansweeper` downloads Lansweeper's LsAgent into `/opt` and points it at our own Lansweeper server; `ujust remove-lansweeper` removes it. Never bake it into the image, which is public. Not the newer IT Agent: that one needs a Lansweeper cloud site. A version bump changes the version and SHA-256 together (steps in the script); `ik-lansweeper-update.timer` then updates machines that have it installed.
    - **`usr/libexec/ik-os/lansweeper/rpm`**: Wrapper that only `ls-agent.service` has in its PATH. It adds what LsAgent would miss to the real `rpm -qa` output: the apps unpacked by hand in `build.sh` (add new ones to `unpackaged-apps` there), per-user Flatpaks and Homebrew. Don't port ik-os-next's `dpkg-query` instead: LsAgent then skips `rpm` and loses every RPM package.
- **`./flatpaks/`**: Manifests for Flatpaks to be installed post-deployment using `ujust install-system-flatpaks`.
- **`./logos/`**: Branding assets for GDM and Plymouth watermarks.
- **`./teams-backgrounds/`**: Company Microsoft Teams video backgrounds, served by `ik-teams-backgrounds.service` in place of the Microsoft assets named in `slots.txt`.
- **`./backgrounds/`**: Company desktop wallpapers, installed to `/usr/share/backgrounds/ik-os/` and offered in GNOME Settings. The default is `DEFAULT_BG` in `build.sh`.

## Build, Test, and Development Commands

Automation is handled via `just`.

- **Build image**: `just build` (uses `podman`)
- **Clean artifacts**: `just clean`
- **Lint Justfile**: `just check`
- **Format Justfile**: `just fix`
- **Image Linting**: Performed automatically during build via `bootc container lint`.

## Coding Style & Naming Conventions

- **Shell Scripts**: Must start with `set -ouex pipefail` for strict error handling and debugging.
- **Justfile**: Indented with tabs (as per `just` default) and must be formatted using `just --fmt`.
- **System Layout**: Files in `./system_files/` must mirror their destination paths (e.g., `./system_files/etc/...`).

## Testing Guidelines

The build process includes a verification step using `bootc container lint`. Ensure any changes to the system layout or package management don't break `bootc` compatibility.

## Commit Guidelines

Follow the informal but descriptive pattern seen in the history:
- `added <feature>`: For new capabilities or assets.
- `bugfix <component>`: For resolving issues.
- `switched to <base>`: For base image updates.
