"""1.0.1: the module builds on Rocky 10 kernels; `awg31 nginx` sees a clashing site and can replace its own."""
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NGINX_T = '''# configuration file /etc/nginx/nginx.conf:
http { include /etc/nginx/conf.d/*.conf; include /etc/nginx/sites-enabled/*; }
# configuration file /etc/nginx/conf.d/edge.conf:
server {
    listen 127.0.0.1:7443 ssl proxy_protocol;
    server_name office.example.com;
}
# configuration file /etc/nginx/sites-enabled/awg.conf:
server {
    listen 8443 ssl;   # a comment with { a brace
    server_name vpn.example.com www.example.com;
    location / { proxy_pass http://127.0.0.1:1; }
}
# configuration file /etc/nginx/sites-enabled/other.conf:
server {
    listen 127.0.0.1:5443 ssl;
    server_name vpn.example.com;
}
# configuration file /etc/nginx/stream.d/edge.conf:
stream { server { listen 203.0.113.1:443; proxy_pass backend; } }
# configuration file /etc/nginx/conf.d/awg31-panel.conf:
server {
    listen 8443 ssl;
    server_name vpn.example.com;
}
'''


def clash(host, port, *skip):
    script = f'source "{ROOT}/scripts/setup-nginx.sh"; proxy_find_clash "$@"'
    return subprocess.run(['bash', '-c', script, 'x', host, port, *skip], input=NGINX_T, capture_output=True,
                          text=True, check=True).stdout.split()


def test_a_site_with_the_same_name_on_the_same_port_is_found():
    assert clash('vpn.example.com', '8443', '/etc/nginx/conf.d/awg31-panel.conf') == ['/etc/nginx/sites-enabled/awg.conf']
    assert clash('www.example.com', '8443') == ['/etc/nginx/sites-enabled/awg.conf']
    assert clash('vpn.example.com', '443') == []                # the stream listener has no name
    assert clash('vpn.example.com', '5443') == []               # a loopback listener does not clash with ours
    assert clash('other.example.com', '8443') == []


def test_nginx_setup_offers_replacing_and_turning_off_and_puts_everything_back_on_failure():
    text = (ROOT / 'scripts/setup-nginx.sh').read_text()
    assert 'PROXY_INTERACTIVE=1; proxy_interactive' in text
    assert "proxy_ask_yes 'Replace it? The current one is kept in /root" in text
    assert "proxy_ask_yes 'Turn it off? It is moved to /root" in text
    # Unattended runs (the wizard) never move anything: they stop with the reason.
    assert '[[ "${PROXY_INTERACTIVE:-0}" == 1 ]] || proxy_die "Nginx config already exists' in text
    assert '[[ "${PROXY_INTERACTIVE:-0}" == 1 ]] || proxy_die "Turn that site off' in text
    # The rollback moves the files back.
    cleanup = text.split('proxy_cleanup_on_error() {', 1)[1].split('\n    }\n', 1)[0]
    assert 'for item in "${moved[@]}"; do mv -f -- "${item#*|}" "${item%%|*}"' in cleanup
    # The clash check runs before a certificate is requested or a file is written.
    main = text.split('proxy_main() {', 1)[1]
    assert main.index('proxy_find_clash') < main.index('certbot certonly') < main.index('proxy_render_config')


def fake_kernel(tmp_path, files):
    kernel = tmp_path / 'kernel'
    for name, text in files.items():
        (kernel / name).parent.mkdir(parents=True, exist_ok=True)
        (kernel / name).write_text(text)
    return kernel


COMPAT = '''#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 16, 0)
#ifndef timer_container_of
#define timer_container_of from_timer
#endif
#endif

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 17, 0)
#include <linux/in6.h>
struct sockaddr_inet {
	unsigned short	sa_family;
};
#endif

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 17, 0)
#include <linux/netdevice.h>
static inline void netif_threaded_enable(struct net_device *dev) { }
#endif

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 15, 0)
#define COMPAT_CANNOT_USE_RTNL_NEWLINK_PARAMS
struct rtnl_newlink_params {
	struct net *src_net;
};
#endif

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 19, 0)
#include <crypto/blake2s.h>
#define blake2s_ctx blake2s_state
#endif

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 16, 0)
#include <crypto/chacha.h>
struct chacha_state {
	u32 x[16];
};
#endif

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 18, 0)
#define WQ_PERCPU 0
#endif
'''


def run_compat(tmp_path, files):
    src = tmp_path / 'src'
    (src / 'compat').mkdir(parents=True)
    (src / 'compat' / 'compat.h').write_text(COMPAT)
    reply = subprocess.run(['python3', ROOT / 'scripts/kmod-compat.py', fake_kernel(tmp_path, files), src],
                           capture_output=True, text=True)
    return reply, (src / 'compat' / 'compat.h').read_text()


def test_stand_ins_the_kernel_already_has_are_switched_off(tmp_path):
    # As on Rocky 10 (6.12.0-264): four of them backported, one of them outside its usual header.
    reply, compat = run_compat(tmp_path, {
        'include/net/rtnetlink.h': 'struct rtnl_newlink_params {\n',
        'include/linux/netdevice.h': 'void netif_threaded_enable(struct net_device *dev);\n',
        'include/uapi/linux/somewhere.h': 'struct sockaddr_inet {\n',
        'include/linux/workqueue.h': 'WQ_PERCPU = 1 << 8,\n'})
    assert reply.returncode == 0, reply.stderr
    assert 'sockaddr_inet, netif_threaded_enable, struct rtnl_newlink_params, WQ_PERCPU' in reply.stdout
    assert compat.count('#if 0 /* awg31: the kernel already has this') == 4
    assert '#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 19, 0)\n#include <crypto/blake2s.h>' in compat     # not backported
    assert '#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 16, 0)\n#ifndef timer_container_of' in compat      # guarded already


def test_a_kernel_without_backports_keeps_the_source_as_it_is(tmp_path):
    reply, compat = run_compat(tmp_path, {'include/linux/netdevice.h': 'struct net_device;\n'})
    assert reply.returncode == 0 and reply.stdout == '' and compat == COMPAT


def test_an_unexpected_source_stops_the_build(tmp_path):
    src = tmp_path / 'src'
    (src / 'compat').mkdir(parents=True)
    (src / 'compat' / 'compat.h').write_text('#define something_else 1\n')
    reply = subprocess.run(['python3', ROOT / 'scripts/kmod-compat.py', tmp_path, src], capture_output=True, text=True)
    assert reply.returncode != 0 and 'has no' in reply.stderr


def test_the_installer_uses_it_before_the_build():
    prepare = (ROOT / 'scripts/prepare-awg31.sh').read_text()
    source = (ROOT / 'scripts/kmod-source.sh').read_text()       # 1.0.4: shared with the weekly kernel check
    assert prepare.index('scripts/kmod-source.sh') < prepare.index('make -C "$work/module/src" dkms-install')
    assert 'scripts/kmod-compat.py' in source
    # The UDP tunnel patch expects the pinned text around its hunk (the WQ_PERCPU block is its context):
    # it goes first (its context changed on the 7.0 kernel of the CI runner otherwise).
    assert source.index('git -C "$dir" apply "$patch_file"') < source.index('python3 "$ROOT/scripts/kmod-compat.py"')
    patch = (ROOT / 'patches/ubuntu-26.04-udp-tunnel-pr265.patch').read_text()
    assert ' #if LINUX_VERSION_CODE < KERNEL_VERSION(6, 18, 0)' in patch
    assert shutil.which('python3')


def test_an_update_builds_a_missing_module_for_the_running_and_the_newest_kernel():
    installer = (ROOT / 'install.sh').read_text()
    upgrade = installer.split('if [[ "$MODE" == upgrade ]]; then', 1)[1].split('\nfi\n', 1)[0]
    assert 'modinfo -k "$k" -F version amneziawg' in upgrade and 'AWG31_KERNEL="$k" bash "$PROJECT/scripts/prepare-awg31.sh"' in upgrade
    assert upgrade.index('upgrade-core.sh') < upgrade.index('AWG31_KERNEL=')
    prepare = (ROOT / 'scripts/prepare-awg31.sh').read_text()
    assert 'kernel="${AWG31_KERNEL:-$running}"' in prepare
    # Another kernel: only the module is built (no modprobe of a kernel that is not running).
    other = prepare.split('if [[ "$kernel" != "$running" ]]; then', 1)[1].split('\nfi\n', 1)[0]
    assert 'exit 0' in other and 'modprobe' not in other
    assert prepare.index('if [[ "$kernel" != "$running" ]]; then') < prepare.index('if ! modprobe amneziawg; then')
    # The daily check now points to a command that does what it says.
    assert 'run sudo awg31 update: it builds the module for the new kernel' in (ROOT / 'scripts/kernel-check.sh').read_text()
