#!/bin/bash
# =============================================================================
# Build wazuh-autodeploy_1.0_amd64.deb on the Wazuh server.
# Idempotent: wipes and rebuilds the tree, then produces the .deb.
# =============================================================================
set -euo pipefail

BUILD="/tmp/wazuh-autodeploy-build"
DEB="/tmp/wazuh-autodeploy_1.0_amd64.deb"
SRC=/tmp/wazuh-autodeploy-src

echo "=== staging tree ==="
rm -rf "$BUILD"
mkdir -p "$BUILD/DEBIAN" \
         "$BUILD/usr/share/wazuh-autodeploy" \
         "$BUILD/etc/wazuh-autodeploy"

# ---- control ----------------------------------------------------------------
cat > "$BUILD/DEBIAN/control" <<'EOF'
Package: wazuh-autodeploy
Version: 1.0
Section: admin
Priority: optional
Architecture: amd64
Depends: curl, gnupg, ca-certificates
Maintainer: GOAD Lab <vagrant@wazuh-server>
Description: Unattended Wazuh agent deployment for Ubuntu/Debian
 Installs the Wazuh agent, enrolls it against the manager configured in
 /etc/wazuh-autodeploy/autodeploy.conf, writes Linux log-collection config
 for syslog/auth/dpkg/auditd, and verifies enrollment before exiting.
 .
 Permissive enrollment: when the manager runs with use_password=no the
 configured password is ignored and a warning is logged.
EOF

# ---- conffiles: dpkg keeps local edits to autodeploy.conf -------------------
echo "/etc/wazuh-autodeploy/autodeploy.conf" > "$BUILD/DEBIAN/conffiles"

# ---- default config ---------------------------------------------------------
cat > "$BUILD/etc/wazuh-autodeploy/autodeploy.conf" <<'EOF'
# Wazuh auto-deploy configuration.
# Edit before installing, then: sudo dpkg -i wazuh-autodeploy_1.0_amd64.deb
# To change after install: edit this file and run
#   sudo dpkg-reconfigure wazuh-autodeploy

MANAGER_IP=192.168.56.50
ENROLL_PASSWORD=
MANAGER_PORT=1514
ENROLL_PORT=1515
AGENT_NAME=
EOF

# ---- payload ----------------------------------------------------------------
cp "$SRC/postinst" "$BUILD/DEBIAN/postinst"
cp "$SRC/prerm"    "$BUILD/DEBIAN/prerm"
chmod 0755 "$BUILD/DEBIAN/postinst" "$BUILD/DEBIAN/prerm"

cp "$SRC/deploy.sh" "$BUILD/usr/share/wazuh-autodeploy/deploy.sh"
chmod 0755 "$BUILD/usr/share/wazuh-autodeploy/deploy.sh"

# ---- control metadata -------------------------------------------------------
INSTALLED=$(du -sk "$BUILD" --exclude=DEBIAN | cut -f1)
{
  echo "Installed-Size: $INSTALLED"
} >> "$BUILD/DEBIAN/control"

chmod 0644 "$BUILD/DEBIAN/control" "$BUILD/DEBIAN/conffiles"
chmod 0644 "$BUILD/etc/wazuh-autodeploy/autodeploy.conf"

# Ownership: --root-owner-group forces root/root inside the archive regardless
# of who runs the build. Plain `dpkg-deb --build` as a normal user records the
# BUILDER's uid/gid instead - the previous artefact shipped vagrant/vagrant, so
# its files would extract owned by that user on the target host. The chown below
# is only belt-and-braces for the staging tree when running as root.
if [ "$(id -u)" -eq 0 ]; then
    chown -R root:root "$BUILD"
fi

echo "=== lint postinst/prerm ==="
bash -n "$BUILD/DEBIAN/postinst" && echo "  postinst syntax OK"
bash -n "$BUILD/DEBIAN/prerm"    && echo "  prerm syntax OK"

echo "=== build ==="
dpkg-deb --build --root-owner-group "$BUILD" "$DEB"
echo
ls -lh "$DEB"
echo
echo "=== ownership inside archive (must be root/root) ==="
dpkg-deb --contents "$DEB" | head -8
echo
echo "=== control ==="
dpkg-deb --field "$DEB" Package Version Architecture Depends Installed-Size
