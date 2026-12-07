pkgname=npu-sentry
pkgver=0.1.0
pkgrel=1
pkgdesc='Local host security monitoring and FastFlowLM triage for AMD Ryzen AI'
arch=('x86_64')
url='https://github.com/ohkola-industrial-security/npu-sentry'
depends=('python' 'systemd' 'iproute2' 'procps-ng' 'libnotify' 'fastflowlm' 'xrt-plugin-amdxdna')
optdepends=('networkmanager: Wi-Fi access point and security monitoring'
            'curl: Check the local FastFlowLM API')

# Build from the current checkout. No network fetches or model downloads.
package() {
    cd "$startdir"
    install -Dm755 packaging/npu-sentry "$pkgdir/usr/bin/npu-sentry"
    install -Dm644 -t "$pkgdir/usr/share/npu-sentry/npu_sentry" npu_sentry/*.py
    install -Dm644 -t "$pkgdir/usr/lib/systemd/user" systemd/*.service systemd/*.timer
    install -Dm644 README.md "$pkgdir/usr/share/doc/npu-sentry/README.md"
}
