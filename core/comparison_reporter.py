"""Offline observed-run comparison and a traceable, standalone HTML report."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime
from html import escape
from pathlib import Path

from core.diff_engine import DiffEngine, DiffAnalysisResult
from core.diff_schema import Comparison, GraphDiff, PathDiff, SnapshotDiff
from core.reporter import save_json

FILES = ('scan_manifest.json', 'resources.json', 'findings.json', 'graph.json',
         'attack_paths.json', 'scored_paths.json')


def load_run(folder):
    folder = Path(folder).resolve()
    data = {name: json.loads((folder / name).read_text(encoding='utf-8')) for name in FILES}
    manifest = data['scan_manifest.json']
    if manifest['context'].get('mode') != 'live':
        raise ValueError('Observed comparison requires saved live scans, not simulation/fixtures')
    graph_id = data['graph.json']['graph_id']
    for name in ('attack_paths.json', 'scored_paths.json'):
        if data[name]['graph_id'] != graph_id:
            raise ValueError(f'{name}: graph_id does not match graph.json')
    return data


def compare_saved_runs(base, target):
    """Use the same semantic entity comparison as DiffEngine.compare_observed."""
    bm, tm = base['scan_manifest.json'], target['scan_manifest.json']
    if datetime.fromisoformat(bm['started_at'].replace('Z', '+00:00')) > datetime.fromisoformat(tm['started_at'].replace('Z', '+00:00')):
        raise ValueError('Before scan must not be newer than after scan')
    for key in ('account_id', 'regions'):
        if bm['context'].get(key) != tm['context'].get(key):
            raise ValueError(f'Cannot compare different {key}')
    if set(bm['requested_rule_ids']) != set(tm['requested_rule_ids']):
        raise ValueError('Requested rule scopes differ')
    engine = DiffEngine()
    bg, tg = base['graph.json'], target['graph.json']
    ids = (bg['graph_id'], tg['graph_id'])
    snapshot = SnapshotDiff(
        base_snapshot_ids=[bm['context']['session_id']],
        target_snapshot_ids=[tm['context']['session_id']],
        resources=engine.entity_diff(base['resources.json'], target['resources.json']),
        findings=engine.entity_diff(base['findings.json'], target['findings.json']))
    graph = GraphDiff(*ids, nodes=engine.entity_diff(bg['nodes'], tg['nodes']),
                      edges=engine.entity_diff(bg['edges'], tg['edges']))
    paths = PathDiff(*ids, paths=engine.entity_diff(base['attack_paths.json']['paths'],
                                                 target['attack_paths.json']['paths']))
    scores = [max((x['score'] for x in run['scored_paths.json']['assessments']), default=0)
              for run in (base, target)]
    comparison = Comparison('OBSERVED_BEFORE_AFTER', *ids, graph, paths,
                            scores[0], scores[1], scores[1] - scores[0], snapshot,
                            assumptions=['Saved observations; differences do not establish causation.',
                                         'Completeness is limited by each scan scope and coverage.'])
    return DiffAnalysisResult(comparison, graph, paths, snapshot)


def _e(value):
    return escape(str(value), quote=True)


def _table(headers, rows):
    return '<table><thead><tr>' + ''.join(f'<th>{_e(h)}</th>' for h in headers) + '</tr></thead><tbody>' + ''.join(
        '<tr>' + ''.join(f'<td>{_e(c)}</td>' for c in row) + '</tr>' for row in rows) + '</tbody></table>'


def _leaves(before, after, prefix=''):
    if isinstance(before, dict) and isinstance(after, dict):
        for key in sorted(before.keys() | after.keys()):
            yield from _leaves(before.get(key), after.get(key), prefix + ('.' if prefix else '') + key)
    elif before != after:
        fmt = lambda x: json.dumps(x, ensure_ascii=False) if isinstance(x, (dict, list)) else str(x)
        yield prefix, fmt(before), fmt(after)


def render_comparison(base, target, result, sources):
    """All displayed values come from saved artifacts or semantic DiffEngine output."""
    c = result.comparison
    parts = ['<!doctype html><html lang="vi"><meta charset="utf-8"><title>So sánh hai lần quét AWS</title>',
             '<style>body{font:16px Segoe UI,Arial,sans-serif;color:#182637;background:#eef2f6;margin:0}'
             'main{max-width:1100px;margin:auto;padding:28px;background:white}h1{font-size:26px}h2{font-size:21px}'
             'section{margin:0 0 26px;padding:18px;border:1px solid #cdd5df;border-radius:7px}'
             'table{border-collapse:collapse;width:100%;font-size:14px}th,td{border:1px solid #d9e0e8;padding:9px;text-align:left;overflow-wrap:anywhere}'
             'th{background:#e9eff6}small{color:#536375}pre{white-space:pre-wrap;overflow-wrap:anywhere;font-size:12px}'
             '.tag{color:#12613d;font-weight:600}p{line-height:1.5}details{margin-top:12px}</style><main>',
             '<h1>So sánh hai lần quét AWS</h1><p class="tag">OBSERVED_BEFORE_AFTER · Không phải What-if</p>',
             '<p>Đọc hai bộ kết quả đã lưu; không gọi AWS và không thay đổi tài nguyên. '
             '“Không còn phát hiện” chỉ có ý nghĩa trong phạm vi và độ đầy đủ của hai lần quét.</p>',
             '<section id="observed-summary"><h2>Kết quả đối chiếu</h2>']
    bm, tm = base['scan_manifest.json'], target['scan_manifest.json']
    parts.append(_table(['Thông tin', 'Trước', 'Sau'], [
        ('Thời điểm bắt đầu (UTC)', bm['started_at'], tm['started_at']),
        ('Trạng thái quét', bm['status'], tm['status']),
        ('Coverage complete', bm.get('coverage_complete'), tm.get('coverage_complete')),
        ('Số finding', len(base['findings.json']), len(target['findings.json'])),
        ('Số Attack Path', len(base['attack_paths.json']['paths']), len(target['attack_paths.json']['paths'])),
        ('Điểm rủi ro cao nhất', c.risk_before, c.risk_after)]))
    parts.append('<h2>Attack Path nào thay đổi?</h2>')
    bp = {p['id']: p for p in base['attack_paths.json']['paths']}
    tp = {p['id']: p for p in target['attack_paths.json']['paths']}
    br = {p['path_id']: p['score'] for p in base['scored_paths.json']['assessments']}
    tr = {p['path_id']: p['score'] for p in target['scored_paths.json']['assessments']}
    changed = {p.entity_id for p in result.path_diff.paths.changed}
    rows = []
    for pid in sorted(bp.keys() | tp.keys(), key=lambda k: ((tp.get(k) or bp[k])['path_rule_id'], k)):
        p = tp.get(pid) or bp[pid]
        status = 'Không còn phát hiện' if pid not in tp else 'Mới xuất hiện' if pid not in bp else 'Còn; thông tin thay đổi' if pid in changed else 'Vẫn còn'
        rows.append((p['path_rule_id'], p['name'], bp.get(pid, {}).get('status', '—'), tp.get(pid, {}).get('status', '—'),
                     f'{br.get(pid, "—")} → {tr.get(pid, "—")}', status))
    parts.append(_table(['AP', 'Tên đường', 'Trước', 'Sau', 'Điểm', 'Kết quả'], rows))
    parts.append('</section><section id="finding-changes"><h2>Finding nào thay đổi?</h2>')
    bf={x['id']:x for x in base['findings.json']};tf={x['id']:x for x in target['findings.json']}
    fd=result.snapshot_diff.findings
    rows=[]
    for label, ids in [('Không còn phát hiện',fd.removed_ids),('Mới xuất hiện',fd.added_ids),('Thay đổi bằng chứng',[x.entity_id for x in fd.changed])]:
        for fid in ids:
            f=tf.get(fid) or bf[fid]
            rows.append((f['rule_id'],f.get('resource_id',f.get('resource_ids','—')),label))
    parts.append(_table(['Quy tắc', 'Tài nguyên', 'Kết quả'], rows) if rows else '<p>Không có finding thay đổi.</p>')
    parts.append('</section><section id="resource-changes"><h2>Cấu hình tài nguyên thay đổi</h2>')
    rows=[]
    for change in result.snapshot_diff.resources.changed:
        resource=change.after.get('name') or change.after.get('resource_id') or change.entity_id
        for key,b,a in _leaves(change.before,change.after): rows.append((resource,key,b,a))
    parts.append(_table(['Tài nguyên','Thuộc tính','Trước','Sau'],rows) if rows else '<p>Không có thuộc tính thay đổi trên tài nguyên còn lại.</p>')
    parts.append('<p><small>Không tự quy mọi thay đổi quan sát được cho một thao tác khắc phục duy nhất.</small></p></section>')
    parts.append('<section id="diff-counts"><h2>Tổng hợp dữ liệu so sánh</h2>')
    summary=result.summary()
    parts.append(_table(['Đối tượng','Mới','Không còn','Thay đổi','Còn lại'],[(key,*(summary[key][x] for x in ('added','removed','changed','remaining'))) for key in ('resources','findings','nodes','edges','paths')]))
    parts.append('<p><small>“Thay đổi” là một phần của “Còn lại”, không cộng hai cột này với nhau.</small></p></section>')
    parts.append('<section id="sources"><h2>Nguồn đối chiếu</h2><p>Thời điểm tạo báo cáo so sánh: '+_e(c.generated_at)+' (UTC).</p>')
    for label,run in [('Trước',bm),('Sau',tm)]:
        parts.append('<p>'+_e(label+': '+run['run_id'])+'</p>')
    parts.append('<details><summary>Tệp nguồn và SHA-256</summary><pre>'+_e(json.dumps(sources,ensure_ascii=False,indent=2))+'</pre></details>')
    parts.append('<details><summary>Dữ liệu Diff đầy đủ</summary><pre>'+_e(json.dumps(result.to_dict(),ensure_ascii=False,indent=2))+'</pre></details></section></main></html>')
    return ''.join(parts)


def export_comparison(base_folder, target_folder, output):
    base_folder,target_folder,output=map(lambda p:Path(p).resolve(),(base_folder,target_folder,output))
    if output.exists():
        raise ValueError('Output directory already exists; choose a new directory to preserve earlier results')
    base,target=load_run(base_folder),load_run(target_folder)
    result=compare_saved_runs(base,target)
    sources={str(folder):{name:hashlib.sha256((folder/name).read_bytes()).hexdigest() for name in FILES}
             for folder in (base_folder,target_folder)}
    html=render_comparison(base,target,result,sources)
    output.mkdir(parents=True)
    for name,value in [('comparison',result.comparison),('snapshot_diff',result.snapshot_diff),('graph_diff',result.graph_diff),('path_diff',result.path_diff)]:
        save_json(value.to_dict(),output/(name+'.json'))
    save_json(result.summary(),output/'comparison_summary.json')
    save_json(sources,output/'source_manifest.json')
    (output/'comparison_report.html').write_text(html,encoding='utf-8')
    return output/'comparison_report.html'
