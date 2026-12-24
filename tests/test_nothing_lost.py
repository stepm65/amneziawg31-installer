"""The new look may move a control but not lose it.

tests/interface.json lists what the panel could do in 1.25.0: every route, every field and link in the source, and,
for the pages that open in the tests, every form with its fields. Something new passes. Something missing fails, and
is taken out of the list only on purpose: AWG31_UPDATE_INTERFACE=1 pytest tests/test_nothing_lost.py
"""
import json
import os
import re
from html.parser import HTMLParser
from pathlib import Path

from test_v1210 import fleet  # noqa: F401
from test_workflows import ui  # noqa: F401

from websource import web_source

LIST = Path(__file__).with_name('interface.json')
UPDATE = os.environ.get('AWG31_UPDATE_INTERFACE') == '1'
FIELD_CALLS = r"\b(?:form_field|toggle|choice|number|field|text_field|select_field|check_field)\(\s*'([a-z][a-z0-9_]*)'"
SKIP = ('/logout', '/lang/', '/theme/', '/assets/', '/api/', '/sub/')
START = ('/', '/servers', '/servers?view=map', '/servers?view=access', '/owners', '/monitor', '/maintenance',
         '/servers/awg0', '/servers/awg0/clients', '/servers/awg0/ports', '/servers/awg0/settings',
         '/servers/awg0/clients/alpha', '/servers/awg0/clients/alpha/diagnostics')


def shape(url):
    """An address without what changes from one server, client or owner to the next."""
    url = url.split('#')[0].split('?')[0]
    url = re.sub(r'/clients?/(?!batch|bulk-|rename)[^/]+', lambda m: m[0].rsplit('/', 1)[0]+'/*', url)
    return re.sub(r'/owners/[^/]+', '/owners/*', re.sub(r'awg\d+', '*', url))


class Page(HTMLParser):
    def __init__(self, text):
        super().__init__()
        self.forms, self.links, self.open, self.ids = {}, [], None, {}
        self.loose = []
        self.feed(text)
        for form, name in self.loose:
            if form in self.ids:
                self.forms[self.ids[form]].add(name)

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == 'form':
            self.open = (a.get('method') or 'get').lower()+' '+shape(a.get('action') or '')
            self.forms.setdefault(self.open, set())
            if a.get('id'):
                self.ids[a['id']] = self.open
        elif tag in ('input', 'select', 'textarea', 'button'):
            if tag == 'button' and a.get('formaction'):
                self.forms.setdefault('post '+shape(a['formaction']), set())
            if a.get('name') and a['name'] != 'csrf':
                if a.get('form'):
                    self.loose.append((a['form'], a['name']))
                elif self.open:
                    self.forms[self.open].add(a['name'])
        elif tag == 'a' and (a.get('href') or '').startswith(('/', '?')):
            self.links.append(a['href'])

    def handle_endtag(self, tag):
        if tag == 'form':
            self.open = None


def crawl(client, forms):
    queue, seen = list(START), set()
    while queue and len(seen) < 260:
        url = queue.pop(0).split('#')[0]
        query = url.partition('?')[2]
        key = shape(url)+'?'+'&'.join(sorted(p for p in query.split('&') if p.split('=')[0] in ('tab', 'view', 'part')))
        if key in seen or any(url.startswith(s) for s in SKIP) or re.search(r'/(download|qr|vpn-link|show)$|\.csv$', shape(url)):
            continue
        seen.add(key)
        try:
            answer = client.get(url)
        except Exception:      # the fixture knows nothing of this page: the source list below still covers it
            continue
        if answer.status_code != 200 or 'html' not in answer.headers.get('content-type', ''):
            continue
        page = Page(answer.text)
        for action, names in page.forms.items():
            forms.setdefault(action, set()).update(names)
        queue += [url.split('?')[0]+link if link[0] == '?' else link for link in page.links]
    return seen


def interface(app, forms):
    source = web_source()+Path('src/panel.js').read_text()
    actions = {re.sub(r'\{[^{}]*\}', '*', a) for a in re.findall(r'(?:form)?action="((?:\{[^{}]*\}|[^"{}])+)"', source)}
    fields = set(re.findall(r'''\bname=\\?["']([a-z][A-Za-z0-9_]*)\\?["']''', source)) | set(re.findall(FIELD_CALLS, source))
    routes = {f'{method} {r.path}' for r in app.app.routes for method in getattr(r, 'methods', None) or () if method in ('GET', 'POST')}
    return {'routes': sorted(routes), 'fields': sorted(fields), 'actions': sorted(actions),
            'confirm': sorted(set(re.findall(r'data-confirm-op="([a-z-]+)"', source))),
            'forms': {k: sorted(v) for k, v in sorted(forms.items())}}


def test_every_function_of_the_old_look_is_still_there(ui, request, monkeypatch):  # noqa: F811
    monkeypatch.chdir(LIST.parent.parent)
    forms = {}
    crawl(ui[1], forms)
    bigger = request.getfixturevalue('fleet')[0]      # only now: it changes the sign-in file of the first panel
    crawl(fleet_client(bigger), forms)
    now = interface(ui[0], forms)
    if UPDATE:
        LIST.write_text(json.dumps(now, indent=1)+'\n')
    old = json.loads(LIST.read_text())
    lost = [f'{part}: {item}' for part in ('routes', 'actions', 'fields', 'confirm') for item in old[part] if item not in now[part]]
    for action, names in old['forms'].items():
        if action not in now['forms']:
            lost.append('form: '+action)
        else:
            lost += [f'form: {action}, field {name}' for name in names if name not in now['forms'][action]]
    assert not lost, 'no longer in the panel:\n'+'\n'.join(lost)
    assert len(old['forms']) > 40 and len(old['fields']) > 100      # the crawl itself has not gone blind


def fleet_client(app):
    from fastapi.testclient import TestClient
    client = TestClient(app.app)
    assert client.post('/login', data={'password': 'correct-test-password'}).status_code == 200
    return client


def test_the_number_of_servers_reads_right(ui):  # noqa: F811
    app = ui[0]
    said = {n: app.servers_text(n, True) for n in (1, 2, 4, 5, 11, 12, 21, 22)}
    assert said == {1: '1 сервер', 2: '2 сервера', 4: '4 сервера', 5: '5 серверов', 11: '11 серверов',
                    12: '12 серверов', 21: '21 сервер', 22: '22 сервера'}
    assert (app.servers_text(1, False), app.servers_text(3, False)) == ('1 server', '3 servers')
