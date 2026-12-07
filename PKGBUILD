pkgname=npu-sentry
pkgver=0.3.1
pkgrel=3
pkgdesc='Local host security monitoring and FastFlowLM triage for AMD Ryzen AI'
arch=('x86_64')
url='https://github.com/ohkola-industrial-security/npu-sentry'
license=('Apache-2.0')
options=('!debug' '!strip')  # pure Python: nothing to strip, no debug package
depends=('python' 'python-yaml' 'systemd' 'iproute2' 'procps-ng' 'libnotify'
         'fastflowlm' 'xrt-plugin-amdxdna')
optdepends=('networkmanager: Wi-Fi access point and security monitoring'
            'osquery: osquery rule packs (privileged via osqueryd)'
            'audit: auditd collector'
            'acl: read access to the osqueryd results log (privileged-setup.sh)'
            'curl: Check the local FastFlowLM API')

# Build from the current checkout. No network fetches or model downloads.
package() {
    cd "$startdir"
    local share="$pkgdir/usr/share/npu-sentry"
    install -Dm755 packaging/npu-sentry "$pkgdir/usr/bin/npu-sentry"
    install -Dm644 -t "$share/npu_sentry" npu_sentry/*.py
    install -Dm644 -t "$share/rules/osquery" rules/osquery/*.yaml
    install -Dm644 -t "$share/audit" audit/*.rules
    install -Dm755 privileged-setup.sh "$share/privileged-setup.sh"
    install -Dm644 -t "$pkgdir/usr/lib/systemd/user" systemd/*.service systemd/*.timer
    install -Dm644 README.md "$pkgdir/usr/share/doc/npu-sentry/README.md"
    install -Dm644 LICENSE "$pkgdir/usr/share/licenses/npu-sentry/LICENSE"
    install -Dm644 NOTICE "$pkgdir/usr/share/licenses/npu-sentry/NOTICE"
}
