//! Host eligibility, installation, and terminal server teardown.
use anyhow::Result;

use super::{
    host::{prelude, systemd_unit},
    shell_quote, upload,
};

use crate::provision::{Operation, Request};

pub(in crate::provision) fn probe_script(request: &Request) -> String {
    let mut script = prelude(request);
    script.push_str(r#"
reject_legacy
[ "$(id -u)" = 0 ] || fail sudo
[ -r /etc/os-release ] || fail platform
. /etc/os-release
case "$ID" in debian|ubuntu) ;; *) fail platform ;; esac
[ -d /run/systemd/system ] && [ "$(cat /proc/1/comm)" = systemd ] || fail platform
for program in systemctl ss flock sha256sum base64 install stat timeout sync; do command -v "$program" >/dev/null || fail prerequisites; done
case "$(uname -m)" in x86_64) architecture=amd64 ;; aarch64|arm64) architecture=arm64 ;; *) fail architecture ;; esac
printf 'TUNNELLB_ARCH %s\n' "$architecture"
"#);

    if matches!(request.operation, Operation::Enroll | Operation::Apply) {
        script.push_str(
            r#"
# Older systemd versions silently ignore newer sandbox directives.
systemd_version=$(systemctl --version | awk 'NR == 1 { print $2 }')
case "$systemd_version" in ''|*[!0-9]*) fail platform-version ;; esac
[ "$systemd_version" -ge 244 ] || fail platform-version
"#,
        );
    }

    if request.operation == Operation::Enroll
        || (matches!(request.operation, Operation::Apply | Operation::Reserve)
            && request.publication.as_ref().is_some_and(|p| p.frp_metrics))
    {
        script.push_str(
            r#"
command -v ip >/dev/null || fail prerequisites
ip -6 -o address show dev lo up | grep -Eq ' inet6 ::1/128( |$)' || fail ipv6-loopback
"#,
        );
    }

    if request.operation == Operation::Enroll {
        script.push_str(
            r#"
if [ -e "$binbase" ] || [ -L "$binbase" ]; then
    plain_dir "$binbase"; marker "$binbase/schema" tunnellb-shared-v1
    if [ -e "$binary" ] || [ -L "$binary" ]; then
        check_binary_owner
        plain_file "$binary"
        printf 'TUNNELLB_BINARY %s\n' "$(sha256sum "$binary" | cut -d' ' -f1)"
    fi
fi
"#,
        );
    }

    script.push_str("printf 'TUNNELLB_OK\\n'\n");

    script
}

pub(in crate::provision) fn enroll_script(
    request: &Request,
    binary: Option<&[u8]>,
    expected_digest: &str,
) -> Result<String> {
    let mut script = prelude(request);
    script.push_str(r#"
lock
initialize_host
check_not_uninstalled
claim_directory "$owned"
inspect_firewall
shared_directory "$binbase"
chmod 0755 "$base" "$owned" "$binbase"
if getent passwd "$account" >/dev/null; then
    [ "$(getent passwd "$account" | cut -d: -f5)" = "TunnelLB-$owner" ] && [ "$(id -u "$account")" != 0 ] || fail account-owner
    [ "$(getent passwd "$account" | cut -d: -f7)" = /usr/sbin/nologin ] || fail account-owner
    [ "$(id -gn "$account")" = "$account" ] && [ "$(id -G "$account")" = "$(id -g "$account")" ] || fail account-owner
else
    if getent group "$account" >/dev/null; then fail account-owner; fi
    useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin --comment "TunnelLB-$owner" "$account"
fi
if [ -e "$owned/publications" ] || [ -L "$owned/publications" ]; then plain_dir "$owned/publications"; else mkdir -m 0755 "$owned/publications"; fi
if [ -e "$(dirname "$binary")" ] || [ -L "$(dirname "$binary")" ]; then plain_dir "$(dirname "$binary")"; else mkdir -m 0755 "$(dirname "$binary")"; fi
chmod 0755 "$owned/publications" "$(dirname "$binary")"
stage=$(mktemp -d "$owned/.enroll.XXXXXXXX")
trap 'rm -rf --one-file-system -- "$stage"' EXIT
"#);
    script.push_str(&format!(
        "expected_digest={}\n",
        shell_quote(expected_digest)
    ));

    if let Some(binary) = binary {
        upload(&mut script, "\"$stage/frps\"", binary);
        script.push_str(
            r#"
[ "$(sha256sum "$stage/frps" | cut -d' ' -f1)" = "$expected_digest" ] || fail checksum
if [ -e "$binary" ] || [ -L "$binary" ]; then
    plain_file "$binary"
    [ "$(sha256sum "$binary" | cut -d' ' -f1)" = "$expected_digest" ] || fail checksum
else
    install -o root -g root -m 0755 "$stage/frps" "$(dirname "$binary")/.frps.new"
    sync "$(dirname "$binary")/.frps.new"
    mv -T "$(dirname "$binary")/.frps.new" "$binary"
    sync "$binary" "$(dirname "$binary")"
fi
"#,
        );
    } else {
        script.push_str("plain_file \"$binary\"\n[ \"$(sha256sum \"$binary\" | cut -d' ' -f1)\" = \"$expected_digest\" ] || fail checksum\n");
    }

    upload(
        &mut script,
        "\"$stage/unit\"",
        systemd_unit(&request.server_uid).as_bytes(),
    );
    script.push_str(
        r#"
installed_digest=
if [ -e "$owned/unit.sha256" ] || [ -L "$owned/unit.sha256" ]; then
    plain_file "$owned/unit.sha256"
    installed_digest=$(cat "$owned/unit.sha256")
fi
if [ -e "$unitfile" ] || [ -L "$unitfile" ]; then
    plain_file "$unitfile"
    if ! cmp -s "$stage/unit" "$unitfile"; then
        check_template
    fi
fi
[ ! -e "/etc/systemd/system/$template.d" ] && [ ! -L "/etc/systemd/system/$template.d" ] || fail unit-owner
if [ ! -f "$unitfile" ] || ! cmp -s "$stage/unit" "$unitfile"; then
    install -o root -g root -m 0644 "$stage/unit" "$unitfile.new"
    mv -fT "$unitfile.new" "$unitfile"
    installed_digest=
fi
# If an earlier attempt stopped after the rename, the file already matches
# the requested template, but systemd may still have the old unit loaded.
if [ "$installed_digest" != "$unit_digest" ]; then
    sync "$unitfile" /etc/systemd/system
    systemctl daemon-reload
    printf '%s\n' "$unit_digest" > "$stage/unit.sha256"
    sync "$stage/unit.sha256"
    mv -fT "$stage/unit.sha256" "$owned/unit.sha256"
fi
sync "$owned/unit.sha256" "$owned"
printf 'TUNNELLB_OK\n'
"#,
    );

    Ok(script)
}

pub(in crate::provision) fn uninstall_script(request: &Request) -> Result<String> {
    let mut script = prelude(request);
    script.push_str(
        r#"
lock
initialize_host
if [ -e "$retired" ] || [ -L "$retired" ]; then
    persist_marker "$retired" "$owner"
else
    if [ -e "$owned" ] || [ -L "$owned" ]; then check_owner; fi
    # Persist terminal intent even on an empty host. A delayed first Enroll
    # must not install anything after this Uninstall has completed.
    persist_marker "$retired" "$owner"
fi
if [ -e "$owned" ] || [ -L "$owned" ]; then check_cleanup_owner; fi
if [ -e "$owned/publications" ] || [ -L "$owned/publications" ]; then
    plain_dir "$owned/publications"
    for pub in "$owned/publications/"*; do
        if [ ! -e "$pub" ] && [ ! -L "$pub" ]; then continue; fi
        publication=${pub##*/}
        case "$publication" in ''|*[!a-zA-Z0-9_-]*) fail owner ;; esac
        unit="tunnellb-$owner@$publication.service"
        cleanup_publication
    done
fi
if [ -e "$unitfile" ] || [ -L "$unitfile" ]; then
    check_template
    # An administrator may have removed a publication directory while its
    # process still ran. Stop every remaining owned template instance as well.
    instances=$(systemctl list-units --all --plain --no-legend --no-pager "tunnellb-$owner@*.service")
    while read -r unit rest; do
        [ -n "$unit" ] || continue
        case "$unit" in "tunnellb-$owner@"*.service) ;; *) fail unit-owner ;; esac
        publication=${unit#"tunnellb-$owner@"}
        publication=${publication%.service}
        case "$publication" in ''|*[!a-zA-Z0-9_-]*) fail unit-owner ;; esac
        pub="$owned/publications/$publication"
        cleanup_publication
    done <<< "$instances"
fi
if [ -e "$claims/$owner" ] || [ -L "$claims/$owner" ]; then
    plain_dir "$claims/$owner"; marker "$claims/$owner/owner" "$owner"
    for record in "$claims/$owner/"*.claim; do
        [ -e "$record" ] || [ -L "$record" ] || continue
        read_claim "$record"
        publication=$claim_publication
        pub="$owned/publications/$publication"
        unit="tunnellb-$owner@$publication.service"
        cleanup_publication
        release_claim
    done
    sync "$claims/$owner"
fi
sync "$claims"
if [ -e "$owned/firewall" ] || [ -L "$owned/firewall" ]; then
    plain_dir "$owned/firewall"; marker "$owned/firewall/owner" "$owner"
    # An interrupted installation can leave only durable firewall intent.
    for intent in "$owned/firewall/"*; do
        publication=${intent##*/}
        [ "$publication" != owner ] || continue
        [ -e "$intent" ] || [ -L "$intent" ] || continue
        # A crash before persist_marker's rename leaves no committed profile.
        # These staging files are removed with the owned directory below.
        case "$publication" in *.pending.*) continue ;; esac
        case "$publication" in ''|*[!a-zA-Z0-9_-]*) fail owner ;; esac
        close_firewall
    done
fi
if [ -e "$unitfile" ] || [ -L "$unitfile" ]; then
    check_template
    rm -f -- "$unitfile"
    systemctl daemon-reload
fi
sync /etc/systemd/system
# The shared, immutable versioned binary cache is retained on uninstall:
# another Server can still use it, including a stopped publication.
# The dedicated, locked system account is deliberately retained: an admin may
# have granted it other resources. It has no authorized key or login shell.
rm -rf --one-file-system -- "$owned"
# The per-UID terminal marker is outside the recursively deleted payload.
sync "$base"
printf 'TUNNELLB_OK\n'
"#,
    );

    Ok(script)
}
