import test from 'node:test';
import assert from 'node:assert/strict';
import {demoApi} from '../demo.mjs';

// The demo runs the real scheduler and enrolls sample agents, so a change of the agent protocol can
// break every demo page without breaking any other test.
test('every demo view answers from sample data and stays read-only',()=>{
  const get=(view,query={})=>demoApi('/api/demo/'+view,'GET',new URLSearchParams(query));
  const {runners}=get('agents');
  assert.ok(runners.length>5 && runners.every(r=>r.deployment!=='blocked'));
  const host=runners[0].host;
  for(const view of ['overview','inventory','patches','vulnerabilities','schedules','reports','package-inventory'])assert.equal(typeof get(view),'object',view);
  for(const view of ['host-summary','host-activity','inventory'])assert.equal(typeof get(view,{host}),'object',view);
  assert.throws(()=>demoApi('/api/demo/agents','POST',new URLSearchParams()),/read-only/);
  assert.throws(()=>demoApi('/api/demo/unknown','GET',new URLSearchParams()),/not found/);
});
