"""Every error message the controller (and the panel itself) can raise, as a template with {named} fields.

Used by tests to keep src/locales/controller-errors.json complete (0.50). An f-string field becomes {name}
after the expression it shows; a concatenation `'text: ' + str(exc)` becomes 'text: {detail}'.
"""
import ast
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FILES = ['src/awg31ctl', 'src/awg31mgr', 'src/awg31admin.py', 'src/awg31dns.py', 'src/web.py', 'src/awg31client.py', 'scripts/restore-backup.py',
         *sorted(str(p.relative_to(ROOT)) for p in (ROOT / 'src').glob('*/*.py') if p.parent.name in ('webparts', 'ctl', 'admin'))]
CALLS = {'ValueError', 'RuntimeError', 'SystemExit', 'PermissionError', 'LookupError', 'KeyError', 'FileNotFoundError',
         'FileExistsError', 'OSError', 'die', 'fail', 'Refused'}

def pname(expr, used):
    if isinstance(expr, ast.Name): base = expr.id
    elif isinstance(expr, ast.Attribute): base = expr.attr
    elif isinstance(expr, ast.Subscript):
        inner = expr.value
        if isinstance(expr.slice, ast.Constant) and isinstance(expr.slice.value, str): base = expr.slice.value
        elif isinstance(inner, ast.Name): base = inner.id
        elif isinstance(inner, ast.Call) and isinstance(inner.func, ast.Attribute): base = 'detail'
        else: base = 'value'
    elif isinstance(expr, ast.Call):
        f = expr.func
        if isinstance(f, ast.Name) and f.id in ('str', 'repr', 'len', 'int') and expr.args: return pname(expr.args[0], used) if f.id != 'len' else uniq('count', used)
        if isinstance(f, ast.Name) and f.id == 'getattr': base = 'detail'
        else: base = 'detail'
    elif isinstance(expr, ast.BoolOp): base = pname(expr.values[0], set()) if expr.values else 'value'
    else: base = 'value'
    base = re.sub(r'[^a-z0-9_]', '', base.lower()) or 'value'
    if base in ('exc', 'e', 'err', 'error', 'cp'): base = 'detail'
    return uniq(base, used)

def uniq(base, used):
    name, n = base, 2
    while name in used: name, n = f'{base}{n}', n + 1
    used.add(name); return name

def template(node, used):
    if isinstance(node, ast.Constant) and isinstance(node.value, str): return node.value.replace('{', '{{').replace('}', '}}')
    if isinstance(node, ast.JoinedStr):
        out = ''
        for part in node.values:
            if isinstance(part, ast.Constant): out += part.value.replace('{', '{{').replace('}', '}}')
            else: out += '{' + pname(part.value, used) + '}'
        return out
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        a, b = template(node.left, used), template(node.right, used)
        if a is None and b is None: return None
        return (a if a is not None else '{' + pname(node.left, used) + '}') + (b if b is not None else '{' + pname(node.right, used) + '}')
    return None



def messages():
    """{template: [where, ...]} for every literal message passed to an exception or die()."""
    found = {}
    for name in FILES:
        tree = ast.parse((ROOT / name).read_text())
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or not node.args: continue
            f = node.func
            fname = f.id if isinstance(f, ast.Name) else (f.attr if isinstance(f, ast.Attribute) else '')
            if fname not in CALLS: continue
            t = template(node.args[0], set())
            if not t or not re.search(r'[A-Za-zА-Яа-яЁё]{2}', re.sub(r'\{[a-z0-9_]+\}', '', t)): continue
            found.setdefault(t.replace('{{', '{').replace('}}', '}'), []).append(f'{name}:{node.lineno}')
    return found


def constants():
    """Every string constant of those files (labels such as 'Порт' that go into a message)."""
    out = set()
    for name in FILES:
        out |= {node.value for node in ast.walk(ast.parse((ROOT / name).read_text()))
                if isinstance(node, ast.Constant) and isinstance(node.value, str)}
    return out
