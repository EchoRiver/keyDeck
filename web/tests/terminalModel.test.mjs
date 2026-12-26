import assert from 'node:assert/strict';
import test from 'node:test';
import { savedLayouts, copyLayout, canInsert, changeNode, layout, resizeSplit, reviewedInput } from '../src/terminalModel.ts';

const pane = id => ({ id, kind: 'pane', session: { mode: 'ssh', serverId: id } });
const split = (id, first, second, direction = 'row') => ({
  id, kind: 'split', direction, ratio: 50, children: [first, second],
});

test('Nested splits retain existing leaf identities and occupy the original rectangle', () => {
  const first = pane('A');
  const second = pane('B');
  const third = pane('C');
  const original = split('x', first, second);
  const nested = changeNode(original, 'A', old => split('y', old, third, 'col'));
  const resized = resizeSplit(resizeSplit(nested, 'x', 60), 'y', 40);
  const { panes, dividers } = layout(resized);

  assert.equal(panes[0].pane, first);
  assert.equal(panes[1].pane, third);
  assert.equal(panes[2].pane, second);
  assert.deepEqual(panes.map(p => p.box), [
    { left: 0, top: 0, width: 60, height: 40 },
    { left: 0, top: 40, width: 60, height: 60 },
    { left: 60, top: 0, width: 40, height: 100 },
  ]);
  assert.deepEqual(dividers.map(d => d.at), [60, 40]);

  const closed = changeNode(resized, 'C', () => null);
  assert.equal(layout(closed).panes[0].pane, first);
  assert.equal(changeNode(closed, 'B', () => null), first);
  assert.deepEqual(layout(original).panes.map(p => p.box.width), [50, 50]);
});

test('Out-of-bounds pointer movement preserves visible pane area', () => {
  const tree = split('x', pane('A'), pane('B'));
  assert.equal(resizeSplit(tree, 'x', -10).ratio, 15);
  assert.equal(resizeSplit(tree, 'x', 125).ratio, 85);
});

test('Every line break requires review, even at the end of a single command', () => {
  assert.equal(canInsert('printf abc'), true);
  for (const ending of ['\r', '\n', '\r\n', '\n\n', '\r\r']) {
    assert.equal(canInsert('pwd' + ending), false);
    assert.equal(reviewedInput('pwd' + ending, 'insert'), 'pwd');
    assert.equal(reviewedInput('pwd' + ending + 'whoami', 'insert'), null);
  }
  assert.equal(reviewedInput('one\r\ntwo', 'paste'), 'one\rtwo');
  assert.equal(reviewedInput('one\r\ntwo\n', 'execute'), 'one\rtwo\r');
  assert.equal(reviewedInput('one\ntwo', 'execute'), 'one\rtwo\r');
});

test('Unsupported control characters are never sent through command review', () => {
  for (const control of ['\x1b', '\x03', '\x7f', '\t', '\u2028', '\u2029']) {
    const text = 'echo ' + control + 'test';
    assert.equal(canInsert(text), false);
    for (const action of ['insert', 'paste', 'execute']) assert.equal(reviewedInput(text, action), null);
  }
});

test('Workspace snapshots preserve pane geometry and focus without secrets or temporary identities',()=>{
  const tree=split('x', pane('A'), pane('quick-1'));
  tree.ratio=37;
  tree.children[0].session.password='never-save';
  tree.children[0].savedOutput='never-save';
  const [snapshot]=savedLayouts([{tree,focusedId:'A'}],new Set(['quick-1']));
  assert.equal(snapshot.tree.ratio,37);
  assert.equal(snapshot.focusedId,snapshot.tree.children[0].id);
  assert.deepEqual(snapshot.tree.children[1].session,{mode:'picker'});
  assert.equal(JSON.stringify(snapshot).includes('never-save'),false);
  assert.equal(JSON.stringify(snapshot).includes('quick-1'),false);
  let seq=0;
  const restored=copyLayout(snapshot,()=>String(++seq+100));
  assert.notEqual(restored.focusedId,snapshot.focusedId);
  assert.equal(restored.tree.children[0].id,restored.focusedId);
  assert.equal(restored.tree.children[0].session.serverId,'A');
});

test('Invalid saved layouts cannot create unbounded or duplicate panes',()=>{
  const invalid=split('root',pane('A'),pane('A'));
  assert.throws(()=>savedLayouts([{tree:invalid,focusedId:'A'}]));
  assert.throws(()=>savedLayouts(Array(33).fill({tree:pane('A'),focusedId:'A'})));
  const tree=split('root',pane('A'),pane('B'));
  tree.ratio=NaN;
  assert.throws(()=>savedLayouts([{tree,focusedId:'A'}]));
});
