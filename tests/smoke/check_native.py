"""Only for the disposable install test. Test the installed adapter against real native output."""
import importlib.util
import os
from pathlib import Path
import shutil
import sys
import tempfile

spec = importlib.util.spec_from_file_location('fw', '/usr/local/libexec/awg31/scripts/awg31-firewall.py')
fw = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fw)
run, native = fw.run, fw.native
device = 'awgfwtst0'


def exercise(tool):
    initial = native.inspect(run, tool, device)
    trial = dict(tool=tool, entries=[])
    for proto, number, source in [('udp', '35476', native.ANY), ('tcp', '8443', '192.0.2.9/32'),
                                  ('tcp', '8443', '198.51.100.0/24')]:
        mode = native.change(initial, proto, number, source)
        assert mode == 'allow', initial
        trial['entries'].append(dict(protocol=proto, number=number, source=source, mode=mode,
                                     device=device, zone=initial['zone'], tag=native.tag(tool), layers=[]))
    try:
        native.apply_layer(run, trial, 'live', lambda _: None)
        current = native.inspect(run, tool, device)
        print('Trial:', current, flush=True)
        native.verify(current, trial['entries'])
        if tool == 'firewalld':
            assert current['saved'] == initial['saved']
            native.apply_layer(run, trial, 'saved', lambda _: None)
        native.verify(native.inspect(run, tool, device), trial['entries'], confirmed=True)
    finally:
        native.undo(run, trial)
    assert native.inspect(run, tool, device) == initial
    print(tool, 'verified, original rules intact')


if sys.argv[1] == 'ufw':
    for ns in ('net', 'mnt'):
        assert os.readlink('/proc/self/ns/'+ns) != os.readlink('/proc/1/ns/'+ns)
    with tempfile.TemporaryDirectory() as tmp:
        config = Path(tmp)/'ufw'
        shutil.copytree('/etc/ufw', config)
        run('mount', '--bind', str(config), '/etc/ufw')
        run('ufw', '--force', 'enable')
        run('ufw', 'allow', '34567/udp')
        exercise('ufw')
elif sys.argv[1] == 'firewalld':
    run('ip', 'link', 'add', device, 'type', 'dummy')
    try:
        run('firewall-cmd', '--zone=block', '--add-interface='+device)
        try:
            exercise('firewalld')
        finally:
            run('firewall-cmd', '--zone=block', '--remove-interface='+device)
    finally:
        run('ip', 'link', 'delete', device)
