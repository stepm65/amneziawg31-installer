# Traffic and host telemetry APIs, the I1–I5 (CPS) generators and extra [Interface] lines.
#
# Part of web.py (1.0.3): it runs in web.py's own namespace, in the order of web.PARTS, so every
# name of the panel is shared and tests that replace web.ctl and the like reach this code too.


@app.get('/api/traffic')
@app.get('/servers/{interface}/api/traffic')
def traffic(request: Request, interface: str = '', client: str = ''):
    require_auth(request)
    # Only aggregate counters and enabled/connected client counts. Never send
    # private keys, PSKs, configs or privileged controller metadata to JS.
    try:
        state = control(request,'list')
    except RuntimeError:
        raise HTTPException(status_code=503, detail=tr(lang_of(request), 'traffic_unavailable'))
    clients = state.get('clients', [])
    rx = sum(int(c.get('stats', {}).get('received', 0)) for c in clients)
    tx = sum(int(c.get('stats', {}).get('sent', 0)) for c in clients)
    recent = sum(1 for c in clients if c.get('enabled') and
                 int(c.get('stats', {}).get('handshake', 0)) > time.time() - 180)
    one = {'client': next((x[1:] for x in tree_clients(clients) if x[0] == client), None)} if client else {}
    return Response(json.dumps({'rx': rx, 'tx': tx, 'connected': recent,
                                'clients': len(clients), 'running': bool(state.get('running')), **one}),
                    media_type='application/json', headers={'Cache-Control': 'no-store'})


def _linux_socket_counts():
    """Count active TCP connections and UDP sockets without using netstat/ss."""
    tcp = udp = 0
    for protocol in ('tcp', 'tcp6', 'udp', 'udp6'):
        try:
            lines = (Path('/proc/net') / protocol).read_text().splitlines()[1:]
        except OSError:
            continue  # IPv6 may be disabled in this kernel.
        for line in lines:
            fields = line.split()
            if len(fields) < 4: continue
            if protocol.startswith('tcp'):
                tcp += int(fields[3] == '01')  # ESTABLISHED, not LISTEN.
            else:
                udp += 1  # UDP is connectionless; report sockets, not connections.
    return {'tcp_established':tcp,'udp_sockets':udp}


def _default_uplink():
    """Select the lowest-metric IPv4 default route; never double-count awgN."""
    try:
        rows = Path('/proc/net/route').read_text().splitlines()[1:]
        candidates = []
        for row in rows:
            cols=row.split()
            if len(cols)<8: continue
            iface,dest,flags=cols[0],cols[1],int(cols[3],16)
            if dest=='00000000' and flags & 1 and not iface.startswith(('awg','tun','wg','lo')):
                candidates.append((int(cols[6]),iface))
        return min(candidates)[1] if candidates else None
    except (OSError,ValueError,IndexError):
        return None


def _proc_telemetry():
    """Host-only resource counters. Each unavailable metric remains null."""
    result = {'cpu_total':None,'cpu_idle':None,'cpu_count':os.cpu_count(),
              'mem_total':None,'mem_available':None,'swap_total':None,'swap_free':None,
              'disk_total':None,'disk_free':None,'uptime':None,'panel_rss':None,
              'uplink':None,'wan_rx':None,'wan_tx':None,'tcp_established':None,'udp_sockets':None}
    try:
        cpu = Path('/proc/stat').read_text().splitlines()[0].split()
        counters = [int(v) for v in cpu[1:]]
        result['cpu_total'] = sum(counters)
        result['cpu_idle'] = counters[3] + counters[4]
    except (OSError, ValueError, IndexError): pass
    try:
        memory = {}
        for line in Path('/proc/meminfo').read_text().splitlines():
            key, _, raw = line.partition(':')
            if key in ('MemTotal','MemAvailable','SwapTotal','SwapFree'):
                memory[key] = int(raw.strip().split()[0])*1024
        for target,key in (('mem_total','MemTotal'),('mem_available','MemAvailable'),
                           ('swap_total','SwapTotal'),('swap_free','SwapFree')):
            result[target]=memory.get(key)
    except (OSError, ValueError, IndexError): pass
    try:
        fs=os.statvfs('/')
        result['disk_total']=fs.f_blocks*fs.f_frsize
        result['disk_free']=fs.f_bavail*fs.f_frsize
    except OSError: pass
    try: result['uptime'] = int(float(Path('/proc/uptime').read_text().split()[0]))
    except (OSError, ValueError, IndexError): pass
    try:
        for line in Path('/proc/self/status').read_text().splitlines():
            if line.startswith('VmRSS:'):
                result['panel_rss']=int(line.split()[1])*1024
                break
    except (OSError,ValueError,IndexError): pass
    result.update(_linux_socket_counts())
    uplink=_default_uplink()
    if uplink and re.fullmatch(r'[a-zA-Z0-9_.:-]{1,32}',uplink):
        stats=Path('/sys/class/net')/uplink/'statistics'
        try:
            result['wan_rx']=int((stats/'rx_bytes').read_text())
            result['wan_tx']=int((stats/'tx_bytes').read_text())
            result['uplink']=uplink
        except (OSError,ValueError): pass
    return result


def _interface_uptime(name):
    """Read systemd activation time; no extra privileges, do not guess."""
    if not SERVER_RE.fullmatch(name):return None
    try:
        proc=subprocess.run(['systemctl','show',f'awg-quick@{name}.service',
                             '--property=ActiveEnterTimestampMonotonic','--value'],
                             capture_output=True,text=True,timeout=2,check=False)
        microseconds=int(proc.stdout.strip()) if proc.returncode==0 else 0
        elapsed=time.monotonic()-microseconds/1_000_000
        return int(elapsed) if microseconds>0 and elapsed>=0 else None
    except (ValueError,OSError,subprocess.TimeoutExpired):return None


@app.get('/api/overview/telemetry')
def fleet_telemetry(request: Request, tree: bool = False, only: str = ''):
    require_auth(request)
    admin = is_admin(request)
    lang = lang_of(request)
    instances=[]
    total_rx=total_tx=total_connected=0
    for server in server_list():
        name=server.get('interface','')
        if not SERVER_RE.fullmatch(name) or only and name!=only:continue
        stats={'interface':name,'running':bool(server.get('running')),
               'clients':int(server.get('clients',0)),'rx':None,'tx':None,
               'connected':None,'recorded_bytes':None,'uptime':None}
        try:
            detail=ctl('list',{'interface':name})
            clients=detail.get('clients',[])
            stats['rx']=sum(max(0,int((c.get('stats') or {}).get('received') or 0)) for c in clients)
            stats['tx']=sum(max(0,int((c.get('stats') or {}).get('sent') or 0)) for c in clients)
            stats['recorded_bytes']=sum(max(0,int(c.get('used_bytes') or 0)) for c in clients)
            stats['connected']=sum(int(bool(c.get('enabled') and
                int((c.get('stats') or {}).get('handshake') or 0)>time.time()-180)) for c in clients)
            stats['clients']=len(clients)
            if tree: stats['list']=tree_clients(clients)
            total_rx+=stats['rx'];total_tx+=stats['tx'];total_connected+=stats['connected']
        except (RuntimeError,ValueError,TypeError,KeyError):
            # A stopped/unavailable peer must not blank all other servers.
            pass
        if admin:
            stats['port_warning'] = fleet_port_warning(server, lang)
        if stats['running']:stats['uptime']=_interface_uptime(name)
        instances.append(stats)
    return Response(json.dumps({'rx':total_rx,'tx':total_tx,'connected':total_connected,
                                'instances':instances,**_proc_telemetry()}),
                    media_type='application/json',headers={'Cache-Control':'no-store'})


@app.get('/api/overview/series')
def overview_series(request:Request,window:str='15m'):
    require_auth(request)
    if window not in ('5m','15m','1h'):raise HTTPException(422,'Invalid window')
    series=[]
    for server in server_list():
        name=server.get('interface','')
        if not SERVER_RE.fullmatch(name):continue
        try:
            history=ctl('history',{'interface':name,'window':window})
            points=[{'ts':int(p['ts']),'rx':max(0,int(p['rx'])),
                     'tx':max(0,int(p['tx']))} for p in history.get('points',[]) if isinstance(p,dict)]
            series.append({'interface':name,'points':points})
        except (ValueError,KeyError,TypeError,RuntimeError):
            series.append({'interface':name,'points':[]})
    try: host=ctl('host-history',{'window':window}).get('points',[])
    except (RuntimeError,KeyError,ValueError,TypeError):host=[]
    return Response(json.dumps({'window':window,'bucket_seconds':60,'series':series,'host':host}),
                    media_type='application/json',headers={'Cache-Control':'no-store'})


@app.get('/api/obfuscation/generate')
@app.get('/servers/{interface}/api/obfuscation/generate')
def obfuscation_generate(request: Request, interface: str = '', timing_ranges: bool = False):
    require_auth(request)
    try:
        params = ctl('obfuscation-generate', {})
    except RuntimeError:
        raise HTTPException(status_code=503, detail='Generator unavailable') from None
    params = {key: value for key, value in params.items() if value != ''}
    if timing_ranges:
        params.update({'RekeyAfterTime':'112-118', 'RekeyTimeout':'4-6',
                       'RejectAfterTime':'176-184', 'KeepaliveTimeout':'9-11',
                       'MaxHandshakeAttempts':'8-12'})
    return Response(json.dumps(params),media_type='application/json',
                    headers={'Cache-Control':'no-store'})

CPS_PRESETS = ('random', 'dns', 'stun', 'dtls', 'steam', 'quictls', 'quic')
CPS_SNI_SUGGESTIONS = ('www.google.com', 'www.cloudflare.com', 'www.youtube.com', 'yandex.ru', 'vk.com')
CPS_DNS_NAMES = ('www.google.com', 'www.cloudflare.com', 'www.microsoft.com', 'www.apple.com',
                 'www.wikipedia.org', 'www.github.com')


def cps_value(preset='random', host=''):
    """Build one I-packet expression accepted by awg31ctl.validate_i_fields.

    Only the framing is fixed; identifiers and payload stay random on every send.
    """
    if preset == 'dns':
        # RFC 1035 query: random ID, RD flag, one question, QTYPE=A, QCLASS=IN.
        labels = secrets.choice(CPS_DNS_NAMES).split('.')
        qname = b''.join(bytes([len(part)]) + part.encode('ascii') for part in labels) + b'\x00'
        return '<r 2><b 0x01000001000000000000' + qname.hex() + '00010001>'
    if preset == 'stun':
        # RFC 5389 Binding Request: type, zero length, magic cookie, 96-bit transaction ID.
        return '<b 0x000100002112a442><r 12>'
    if preset == 'dtls':
        # DTLS 1.2 ClientHello of a WebRTC call (use_srtp), with a fresh random field.
        return dtls_client_hello()
    if preset == 'steam':
        # A2S_INFO, the query a Steam client sends to a Source engine game server.
        return '<b 0xffffffff54' + b'Source Engine Query\x00'.hex() + '>'
    if preset == 'quictls':
        # A complete QUIC v1 Initial with a TLS 1.3 ClientHello for `host`: unlike
        # the shape-only template below, it survives decryption by a middlebox.
        return '<b 0x' + quicinitial.build_initial(host or CPS_SNI_SUGGESTIONS[0]).hex() + '>'
    if preset == 'quic':
        # RFC 9000 long header of an Initial packet padded to 1200 bytes:
        # flags, version 1, 8-byte DCID, empty SCID and token, 2-byte length.
        return '<b 0xc30000000108><r 8><b 0x0000449e><r 1000><r 182>'
    return f'<r {secrets.randbelow(80) + 40}>'


@app.get('/api/cps/generate')
def cps_generate(request: Request, preset: str = 'random', host: str = ''):
    require_auth(request)
    if preset not in CPS_PRESETS:
        raise HTTPException(422, 'Invalid preset')
    try:
        value = cps_value(preset, host)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    return Response(json.dumps({'preset': preset, 'value': value}),
                    media_type='application/json', headers={'Cache-Control': 'no-store'})


# Extra [Interface] lines: awg-quick on a router, a container or a Linux gateway.
# The templates stay generic: the LAN interface is found when the tunnel comes up.
# Blocks of the templates: each with its own comment, set apart by a blank line.
# awg-quick runs every hook as (eval "$hook") under set -e -o pipefail: any
# failing step, even an expected one, tears the whole tunnel down again.
EXTRA_BLOCKS = {
    'nat': (
        'PostUp = iptables -t nat -A POSTROUTING -o %i -j MASQUERADE',
        'PostDown = iptables -t nat -D POSTROUTING -o %i -j MASQUERADE || true',
    ),
    'mss': (
        'PostUp = iptables -A FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu',
        'PostDown = iptables -D FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu || true',
    ),
    'table': (
        'Table = 200',
    ),
    'rule': (
        'PostUp = dev=$(ip -o -4 route show default | awk \'{print $5; exit}\' || true); '
        '[ -n "$dev" ] || dev=$(ip -o link show | awk -F\': \' \'$2 != "lo" && $2 !~ /^%i/ {sub(/@.*/, "", $2); print $2; exit}\' || true); '
        'ip rule del priority 300 2>/dev/null || true; ip rule add priority 300 iif "$dev" lookup 200 || true',
        'PostDown = ip rule del priority 300 2>/dev/null || true',
    ),
}
EXTRA_TEMPLATES = (
    ('gateway', ('nat', 'mss', 'table', 'rule')),
    ('mss', ('mss',)),
    ('nat', ('nat',)),
)


def extra_template_text(key, t):
    blocks = dict(EXTRA_TEMPLATES)[key]
    return '\n\n'.join('\n'.join((*(f'# {line}' for line in t('extra_blk_' + block).split('\n')), *EXTRA_BLOCKS[block]))
                       for block in blocks)


# Comments of the templates before 0.29 (one line per template), Russian and English.
EXTRA_OLD_COMMENTS = (
    ('Шлюз для локальной сети: трафик из LAN уходит в туннель', 'Gateway for a local network: LAN traffic goes into the tunnel'),
    ('Clamp MSS: TCP-пакеты подгоняются под MTU туннеля', 'MSS clamping: TCP packets fit the tunnel MTU'),
    ('NAT: трафик за клиентом выходит с его адреса в туннеле', 'NAT: traffic behind the client leaves with its tunnel address'),
)


def localize_extra(value, t):
    """The comments of our own templates in the panel's language: a template inserted in Russian reads in English
    when the panel is in English, and back. Other lines, the user's own comments included, stay as written."""
    if not value: return value
    here = {key: t(key) for key in (f'extra_blk_{b}' for b in EXTRA_BLOCKS)}
    swap = {}
    for lang in TEXT:
        for key, text in here.items():
            other = TEXT[lang].get(key, '')
            if other and other != text:
                for theirs, ours in zip(other.split('\n'), text.split('\n')):
                    swap['# ' + theirs] = '# ' + ours
    english = t('extra_title') == TEXT['en']['extra_title']
    for ru, en in EXTRA_OLD_COMMENTS:
        swap['# ' + (ru if english else en)] = '# ' + (en if english else ru)
    return '\n'.join(swap.get(line.rstrip(), line) for line in value.split('\n'))


def extra_lines_block(prefix, value, t):
    """Textarea with the «Insert a template ▾» menu (variant B chosen by the author)."""
    stored, value = value, localize_extra(value, t)
    field = f'{prefix}-extra-lines'
    items = ''.join(
        f'<button type="button" class="extra-menu-item" role="menuitem" data-extra-target="{field}" '
        f'data-extra-text="{h(extra_template_text(key, t))}"><strong>{h(t("extra_tpl_" + key))}</strong>'
        f'<small>{h(t("extra_tpl_" + key + "_hint"))}</small></button>'
        for key, _ in EXTRA_TEMPLATES)
    label = '' if prefix == 'detail' else f'<label for="{field}"><strong>{h(t("extra_title"))}</strong></label>'
    labelled = f' aria-label="{h(t("extra_title"))}"' if prefix == 'detail' else ''
    return (f'<div class="extra-lines" data-extra-lines>'
            f'<div class="extra-lines-head">{label}'
            f'<details class="extra-menu"><summary class="btn btn-secondary btn-small">{icon("plus",15)}{h(t("extra_insert"))}'
            f'<span class="extra-caret" aria-hidden="true">▾</span></summary>'
            f'<div class="extra-menu-list" role="menu">{items}</div></details></div>'
            f'<textarea id="{field}"{labelled} name="extra_lines" class="extra-text" rows="{min(14, value.count(chr(10)) + 2) if value else 3}" spellcheck="false" '
            f'autocomplete="off" maxlength="4096" placeholder="PostUp = …">{h(value)}</textarea>'
            # The text as stored: saving with only our comments translated keeps it, so the .conf does not change.
            + (f'<input type="hidden" name="extra_lines_stored" value="{h(stored)}">' if stored != value else '')
            + f'<small>{h(t("extra_hint"))}</small></div>')


def cps_block(prefix, values, checked, lang, extra=''):
    """I1–I5 editor shared by the new-client and client-detail forms."""
    t = lambda key: tr(lang, key)
    fields = ''.join(
        f'<div class="field cps-field"><div class="cps-field-head"><label for="{prefix}-i{x}">I{x}</label>'
        f'<button type="button" class="btn btn-secondary btn-small" data-cps-generate="{prefix}-i{x}">'
        f'{icon("restart",14)}{h(t("cps_generate"))}</button></div>'
        f'<textarea id="{prefix}-i{x}" name="i{x}" rows="{3 if x==1 else 2}" maxlength="16384" '
        f'spellcheck="false" autocapitalize="off" autocomplete="off" '
        f'placeholder="&lt;r 48&gt;">{h(values.get(f"i{x}",""))}</textarea></div>'
        for x in range(1, 6))
    options = ''.join(f'<option value="{name}">{h(t("cps_preset_"+name))}</option>' for name in CPS_PRESETS)
    return f'''<details class="cps-box" data-cps data-cps-error="{h(t('cps_generate_failed'))}"><summary>{h(t('cps_label'))}</summary>
          <label class="check-field"><input type="checkbox" name="i_enabled" value="1"{' checked' if checked else ''} data-cps-enabled><span>{h(t('cps_enabled'))}</span></label>
          <p class="info-line">{h(t('cps_hint'))}</p>{extra}
          <div class="cps-preset"><label class="field" for="{prefix}-cps-preset"><span>{h(t('cps_preset'))}</span>
          <select id="{prefix}-cps-preset" data-cps-preset>{options}</select></label>
          <label class="field" for="{prefix}-cps-host"><span>{h(t('cps_host'))}</span>
          <input id="{prefix}-cps-host" type="text" data-cps-host list="{prefix}-cps-hosts" value="{CPS_SNI_SUGGESTIONS[0]}"
                 maxlength="100" spellcheck="false" autocapitalize="off" autocomplete="off" title="{h(t('cps_host_hint'))}">
          <datalist id="{prefix}-cps-hosts">{''.join(f'<option value="{name}">' for name in CPS_SNI_SUGGESTIONS)}</datalist></label>
          <button type="button" class="btn btn-secondary" data-cps-apply="{prefix}-i1">{h(t('cps_preset_apply'))}</button></div>
          <p class="cps-warning">{h(t('cps_preset_note'))}</p>
          <div class="cps-fields">{fields}</div></details>'''
