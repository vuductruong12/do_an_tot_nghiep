import copy
import json
import pytest

from core.comparison_reporter import compare_saved_runs, render_comparison, export_comparison, FILES


def run(graph, session, paths):
    return {
        'scan_manifest.json': {'run_id':session,'started_at':'2026-09-28T01:00:00Z',
            'status':'SUCCESS','coverage_complete':True,'requested_rule_ids':['R1'],
            'context':{'mode':'live','account_id':'123','regions':['r1'],'session_id':session}},
        'resources.json':[{'id':'r1','name':'<script>alert(1)</script>','properties':{'tokens':'optional'}}],
        'findings.json':[{'id':'f1','rule_id':'R1','resource_id':'r1'}],
        'graph.json':{'graph_id':graph,'nodes':[],'edges':[]},
        'attack_paths.json':{'graph_id':graph,'paths':paths},
        'scored_paths.json':{'graph_id':graph,'assessments':[{'path_id':p['id'],'score':70} for p in paths]}}


def pair():
    p={'id':'p1','path_rule_id':'AP-X','name':'Example','status':'POTENTIAL'}
    a=run('g1','s1',[p]);b=run('g2','s2',[])
    b['resources.json'][0]['properties']['tokens']='required';b['findings.json']=[]
    return a,b


def test_real_diff_not_hardcoded_and_no_mutation():
    a,b=pair();original=copy.deepcopy((a,b));result=compare_saved_runs(a,b)
    assert result.summary()['paths']['removed']==1
    assert result.snapshot_diff.base_snapshot_ids==['s1']
    assert result.snapshot_diff.target_snapshot_ids==['s2']
    html=render_comparison(a,b,result,{})
    assert 'OBSERVED_BEFORE_AFTER' in html and 'AP-X' in html
    assert 'Không còn phát hiện' in html and 'optional' in html and 'required' in html
    assert '<script>' not in html and '&lt;script&gt;' in html
    assert (a,b)==original


def test_unchanged_and_added():
    a,b=pair()
    same=compare_saved_runs(a,copy.deepcopy(a))
    assert same.summary()['paths']['removed']==0
    added=compare_saved_runs(b,a)
    assert added.summary()['paths']['added']==1


@pytest.mark.parametrize('key,value',[('account_id','other'),('regions',['other'])])
def test_scope_rejected(key,value):
    a,b=pair();b['scan_manifest.json']['context'][key]=value
    with pytest.raises(ValueError):compare_saved_runs(a,b)


def test_export_and_preserve_inputs(tmp_path):
    a,b=pair();dirs=[tmp_path/'before',tmp_path/'after']
    for folder,data in zip(dirs,[a,b]):
        folder.mkdir()
        for f in FILES:(folder/f).write_text(json.dumps(data[f]),encoding='utf-8')
    html=export_comparison(*dirs,tmp_path/'report')
    assert html.is_file()
    assert json.loads((html.parent/'comparison_summary.json').read_text())['paths']['removed']==1
    with pytest.raises(ValueError):export_comparison(*dirs,tmp_path/'report')
    a['graph.json']['graph_id']='mismatch'
    (dirs[0]/'graph.json').write_text(json.dumps(a['graph.json']))
    with pytest.raises(ValueError):export_comparison(*dirs,tmp_path/'invalid')
    assert not (tmp_path/'invalid').exists()
