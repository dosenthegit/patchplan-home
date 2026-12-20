import test from 'node:test';
import assert from 'node:assert/strict';
// The scheduler reads PATCHPLAN_TIMEZONE at import; the test runner sets Europe/Stockholm.
const {nextDue,resolveWall,wallTime}=await import('../schedule.mjs');

test('N-10: a missing local time moves forward by the gap; a doubled time runs once',{skip:process.env.PATCHPLAN_TIMEZONE!=='Europe/Stockholm'},()=>{
 // 2026-03-29 02:00 -> 03:00 in Europe/Stockholm.
 const gap=resolveWall('2026-03-29T02:30');
 assert.equal(gap.shiftedMinutes,60);
 assert.equal(wallTime(gap.instant),'2026-03-29T03:30');
 assert.equal(resolveWall('2026-03-29T03:30').shiftedMinutes,0);
 // A daily 02:30 job is no longer skipped on the transition day (3.2.3 jumped to 2026-03-30).
 const after=Date.parse('2026-03-28T03:00:00+01:00');
 assert.equal(wallTime(nextDue('2026-03-27T02:30','daily',after)),'2026-03-29T03:30');
 assert.equal(wallTime(nextDue('2026-03-27T02:30','daily',Date.parse('2026-03-29T03:31:00+02:00'))),'2026-03-30T02:30');
 // 2026-10-25 03:00 -> 02:00: 02:30 occurs twice; the job runs once, at the first occurrence.
 const overlap=resolveWall('2026-10-25T02:30');
 assert.equal(overlap.shiftedMinutes,0);
 assert.equal(new Date(overlap.instant).toISOString(),'2026-10-25T00:30:00.000Z');
 const first=nextDue('2026-10-20T02:30','daily',Date.parse('2026-10-24T12:00:00Z'));
 const second=nextDue('2026-10-20T02:30','daily',first);
 assert.equal(new Date(first).toISOString(),'2026-10-25T00:30:00.000Z');
 assert.equal(wallTime(second),'2026-10-26T02:30');
 assert.equal(resolveWall('2026-13-01T00:00'),null);
});
