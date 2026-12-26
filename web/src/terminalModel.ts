export type PaneSession =
  | { mode: 'picker' }
  | { mode: 'local' }
  | { mode: 'ssh'; serverId: string };

export type Pane = { id: string; kind: 'pane'; session: PaneSession };
type Split = { id: string; kind: 'split'; direction: 'row' | 'col'; ratio: number; children: [SplitNode, SplitNode] };
export type SplitNode = Pane | Split;
type Bounds = { left: number; top: number; width: number; height: number };

export function changeNode(tree: SplitNode, target: string, update: (node: SplitNode) => SplitNode | null): SplitNode | null {
  if (tree.id === target) return update(tree);
  if (tree.kind === 'pane') return tree;
  const a = changeNode(tree.children[0], target, update);
  const b = changeNode(tree.children[1], target, update);
  if (!a) return b;
  if (!b) return a;
  if (a === tree.children[0] && b === tree.children[1]) return tree;
  return { ...tree, children: [a, b] };
}

export function resizeSplit(tree: SplitNode, target: string, ratio: number): SplitNode {
  return changeNode(tree, target, (node) => node.kind === 'split'
    ? { ...node, ratio: Math.max(15, Math.min(85, ratio)) }
    : node) ?? tree;
}

export function layout(tree: SplitNode) {
  const panes: { pane: Pane; box: Bounds }[] = [];
  const dividers: { split: Split; box: Bounds; at: number }[] = [];

  const visit = (node: SplitNode, box: Bounds) => {
    if (node.kind === 'pane') {
      panes.push({ pane: node, box });
      return;
    }
    const [axis, size] = node.direction === 'row' ? ['left', 'width'] as const : ['top', 'height'] as const;
    const firstSize = box[size] * node.ratio / 100;
    const at = box[axis] + firstSize;
    dividers.push({ split: node, box, at });
    visit(node.children[0], { ...box, [size]: firstSize });
    visit(node.children[1], { ...box, [axis]: at, [size]: box[size] - firstSize });
  };

  visit(tree, { left: 0, top: 0, width: 100, height: 100 });
  return { panes, dividers };
}

export function canInsert(text: string): boolean {
  return !!text.trim() && !/[\x00-\x1f\x7f-\x9f\u2028\u2029]/.test(text);
}

export function hasUnsafeControls(text: string): boolean {
  return /[\x00-\x09\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029]/.test(text);
}

export function reviewedInput(text: string, action: 'insert' | 'execute' | 'paste'): string | null {
  if (!text.trim() || hasUnsafeControls(text)) return null;
  if (action === 'insert') {
    const singleLine = text.replace(/[\r\n]+$/, '');
    return canInsert(singleLine) ? singleLine : null;
  }
  const body = text.replace(/\r\n?|\n/g, '\r');
  return action === 'execute' && !body.endsWith('\r') ? body + '\r' : body;
}

export type SessionLayout = { tree:SplitNode; focusedId:string };
export type WorkspacePreset = {id:string;name:string;tabs:SessionLayout[];updated:number};

export function copyLayout(input:SessionLayout, nextId:()=>string, exclude:Set<string>=new Set()):SessionLayout {
  const seen=new Set<string>();
  let focusedId='';
  let first='';
  function copy(n:SplitNode, depth:number):SplitNode{
    if(depth>16||seen.size>=127||typeof n?.id!=='string'||!n.id||seen.has(n.id))throw new Error('工作空间布局无效或过大');
    seen.add(n.id);
    const id=nextId();
    if(n.kind==='split'){
      if(!['row','col'].includes(n.direction)||!Number.isFinite(n.ratio)||n.children?.length!==2)throw new Error('分屏数据无效');
      return {id,kind:'split',direction:n.direction,ratio:Math.min(85,Math.max(15,n.ratio)),
        children:[copy(n.children[0],depth+1),copy(n.children[1],depth+1)]};
    }
    if(n.kind!=='pane')throw new Error('会话类型无效');
    if(!first)first=id;
    if(input.focusedId===n.id)focusedId=id;
    const s=n.session;
    if(s.mode==='ssh' && typeof s.serverId==='string' && !exclude.has(s.serverId))return {id,kind:'pane',session:{mode:'ssh',serverId:s.serverId}};
    return {id,kind:'pane',session:s.mode==='local'?{mode:'local'}:{mode:'picker'}};
  }
  const tree=copy(input.tree,0);
  return {tree,focusedId:focusedId||first};
}

export function savedLayouts(tabs:SessionLayout[],exclude:Set<string>=new Set()){
  if(!Array.isArray(tabs)||!tabs.length||tabs.length>32)throw new Error('每个工作空间可保存 1–32 个标签');
  let i=0;
  return tabs.map(t=>copyLayout(t,()=>String(++i),exclude));
}
