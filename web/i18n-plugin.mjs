import { transformSync } from '@babel/core';
import path from 'node:path';

export const I18N_FN = '__i18nT';
const CJK_RE = /[\u3000-\u303f\u3400-\u9fff\uff00-\uffef]/;
const TRANSLATE_ATTRS = new Set(['title', 'placeholder', 'aria-label']);
const SKIP_FILES = new Set(['i18n.ts']);

/** 与 Babel/JSX 运行时一致地计算 JSX 文本节点的实际文本（折叠缩进换行、保留行内前后空格） */
export function cleanJSXText(source) {
  const lines = source.split(/\r\n|\n|\r/);
  let lastNonEmptyLine = 0;
  for (let i = 0; i < lines.length; i++) {
    if (/[^ \t]/.test(lines[i])) lastNonEmptyLine = i;
  }
  let str = '';
  for (let i = 0; i < lines.length; i++) {
    const isFirstLine = i === 0;
    const isLastLine = i === lines.length - 1;
    let line = lines[i].replace(/\t/g, ' ');
    if (!isFirstLine) line = line.replace(/^ +/, '');
    if (!isLastLine) line = line.replace(/ +$/, '');
    if (line) {
      if (i !== lastNonEmptyLine) line += ' ';
      str += line;
    }
  }
  return str;
}

function flattenPlus(node, parts) {
  if (node.type === 'BinaryExpression' && node.operator === '+') {
    flattenPlus(node.left, parts);
    flattenPlus(node.right, parts);
    return;
  }
  if (node.type === 'StringLiteral') {
    const last = parts[parts.length - 1];
    if (last && last.kind === 'text') last.text += node.value;
    else parts.push({ kind: 'text', text: node.value });
    return;
  }
  parts.push({ kind: 'expr', node });
}

function plusHasCJKLiteral(node) {
  if (node.type === 'BinaryExpression' && node.operator === '+') {
    return plusHasCJKLiteral(node.left) || plusHasCJKLiteral(node.right);
  }
  return node.type === 'StringLiteral' && CJK_RE.test(node.value);
}

function lineRangeIgnored(node, ignoredLines) {
  const loc = node.loc;
  if (!loc) return false;
  for (let line = loc.start.line; line <= loc.end.line; line++) {
    if (ignoredLines.has(line)) return true;
  }
  return false;
}

function inTypePosition(p) {
  let cur = p.parentPath;
  while (cur) {
    if (cur.isTSLiteralType && cur.isTSLiteralType()) return true;
    if (cur.isTSTypeAnnotation && cur.isTSTypeAnnotation()) return true;
    if (cur.isTSTypeAliasDeclaration && cur.isTSTypeAliasDeclaration()) return true;
    if (cur.isProgram && cur.isProgram()) break;
    cur = cur.parentPath;
  }
  return false;
}

/**
 * 把源码中的中文展示文案包装为 __i18nT(...)，让界面可以在中文 / 英文间切换。
 * 注意：纯数据/逻辑用的中文字符串（比较、存储键、脚本命令等）需在源码行尾加 i18n-ignore 注释跳过。
 */
export function transformSource(code, filename, { collectOnly = false } = {}) {
  const base = path.basename(filename);
  if (SKIP_FILES.has(base) || filename.includes(`${path.sep}locales${path.sep}`) || filename.includes('/locales/')) {
    return { code, keys: [] };
  }
  if (code.includes('i18n-ignore-file')) return { code, keys: [] };

  const ignoredLines = new Set();
  code.split(/\r\n|\n|\r/).forEach((line, index) => {
    if (line.includes('i18n-ignore')) ignoredLines.add(index + 1);
  });

  const collected = new Map();
  let touched = false;

  const plugin = ({ types: t }) => {
    const makeCall = (key, exprs, loc) => {
      touched = true;
      if (!collected.has(key)) {
        collected.set(key, { file: base, line: loc?.start?.line ?? 0 });
      }
      const args = [t.stringLiteral(key)];
      if (exprs && exprs.length) args.push(t.arrayExpression(exprs));
      return t.callExpression(t.identifier(I18N_FN), args);
    };

    const isIgnored = (node) => lineRangeIgnored(node, ignoredLines);

    const enclosedByPlusRoot = (p) => {
      let cur = p;
      let inside = false;
      while (cur.parentPath && cur.parentPath.isBinaryExpression() && cur.parentPath.node.operator === '+') {
        cur = cur.parentPath;
        inside = true;
      }
      if (!inside) return null;
      if (!plusHasCJKLiteral(cur.node) || isIgnored(cur.node)) return null;
      return cur;
    };

    return {
      name: 'kd-i18n',
      visitor: {
        JSXText(p) {
          const cleaned = cleanJSXText(p.node.value);
          if (!cleaned || !CJK_RE.test(cleaned) || isIgnored(p.node)) return;
          p.replaceWith(t.jsxExpressionContainer(makeCall(cleaned, null, p.node.loc)));
        },
        JSXAttribute: {
          exit(p) {
            const name = p.node.name;
            if (!name || name.type !== 'JSXIdentifier' || !TRANSLATE_ATTRS.has(name.name)) return;
            const value = p.node.value;
            if (!value || value.type !== 'StringLiteral' || !CJK_RE.test(value.value) || isIgnored(value)) return;
            p.node.value = t.jsxExpressionContainer(makeCall(value.value, null, value.loc));
          },
        },
        TemplateLiteral: {
          exit(p) {
            if (isIgnored(p.node) || inTypePosition(p)) return;
            if (p.parentPath.isTaggedTemplateExpression()) return;
            const quasis = p.node.quasis;
            if (!quasis.some((q) => CJK_RE.test(q.value.cooked ?? q.value.raw ?? ''))) return;
            let key = '';
            quasis.forEach((q, index) => {
              key += q.value.cooked ?? q.value.raw ?? '';
              if (index < p.node.expressions.length) key += `{${index}}`;
            });
            p.replaceWith(makeCall(key, p.node.expressions, p.node.loc));
          },
        },
        BinaryExpression: {
          exit(p) {
            if (p.node.operator !== '+') return;
            if (p.parentPath.isBinaryExpression() && p.parentPath.node.operator === '+') return;
            if (isIgnored(p.node) || !plusHasCJKLiteral(p.node)) return;
            const parts = [];
            flattenPlus(p.node, parts);
            let key = '';
            const exprs = [];
            for (const part of parts) {
              if (part.kind === 'text') key += part.text;
              else {
                key += `{${exprs.length}}`;
                exprs.push(part.node);
              }
            }
            if (!CJK_RE.test(key)) return;
            p.replaceWith(makeCall(key, exprs, p.node.loc));
          },
        },
        StringLiteral: {
          exit(p) {
            const value = p.node.value;
            if (!CJK_RE.test(value)) return;
            if (isIgnored(p.node) || inTypePosition(p)) return;
            if (p.parentPath.isJSXAttribute()) return;
            if (p.parentPath.isCallExpression() && p.parentPath.node.callee.type === 'Identifier' && p.parentPath.node.callee.name === I18N_FN) return;
            if (p.parentPath.isImportDeclaration() || p.parentPath.isExportNamedDeclaration() || p.parentPath.isExportAllDeclaration()) return;
            if (p.parentPath.isDirective() || p.parentPath.isDirectiveLiteral()) return;
            if (p.parentPath.isObjectProperty() && p.parentPath.node.key === p.node && !p.parentPath.node.computed) return;
            if ((p.parentPath.isObjectMethod() || p.parentPath.isClassMethod() || p.parentPath.isClassProperty()) && p.parentPath.node.key === p.node) return;
            if ((p.parentPath.isMemberExpression() || p.parentPath.isOptionalMemberExpression()) && p.parentPath.node.property === p.node && !p.parentPath.node.computed) return;
            if (p.parentPath.isLabeledStatement() || p.parentPath.isBreakStatement() || p.parentPath.isContinueStatement()) return;
            if (p.parentPath.isCallExpression() && p.parentPath.node.callee === p.node) return;
            if (enclosedByPlusRoot(p)) return;
            p.replaceWith(makeCall(value, null, p.node.loc));
          },
        },
      },
    };
  };

  const result = transformSync(code, {
    filename,
    babelrc: false,
    configFile: false,
    sourceType: 'module',
    parserOpts: { plugins: ['jsx', 'typescript'] },
    generatorOpts: { comments: true, retainLines: false, jsescOption: { minimal: true } },
    plugins: [plugin],
  });
  if (!result || !result.code) return { code, keys: [] };

  let out = result.code;
  if (touched && !collectOnly) {
    const relative = path.relative(path.dirname(filename), path.resolve(path.dirname(filename), 'i18n')).replace(/\\/g, '/');
    const spec = relative.startsWith('.') ? relative : `./${relative}`;
    out = `import { t as ${I18N_FN} } from '${spec}';\n${out}`;
  }
  return { code: out, keys: Array.from(collected.entries()).map(([key, meta]) => ({ key, ...meta })) };
}

/** Vite 插件：在 React/TS 处理前转换 src 下的源码 */
export function i18nPlugin() {
  return {
    name: 'kd-i18n-transform',
    enforce: 'pre',
    transform(code, id) {
      const cleanId = id.split('?')[0];
      if (!/\.(tsx?|jsx?)$/.test(cleanId)) return null;
      if (!cleanId.includes(`${path.sep}src${path.sep}`) && !cleanId.includes('/src/')) return null;
      const result = transformSource(code, cleanId);
      if (result.code === code) return null;
      return { code: result.code, map: null };
    },
  };
}
