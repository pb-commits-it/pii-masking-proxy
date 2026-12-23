import { Fragment, type VNode } from 'preact';
import { loadWorkbench, type WorkbenchPins } from './load-workbench.ts';
import { AuditLogView } from './pages/AuditLogApp.tsx';
import { InspectorView } from './pages/InspectorApp.tsx';
import { MethodView } from './pages/MethodApp.tsx';
import { OverviewView } from './pages/OverviewApp.tsx';
import type { LiveSandboxState, ScreenKey, WorkbenchDataset } from './types.ts';

export { loadWorkbench, type WorkbenchPins };

export function renderScreenTitle(screen: string): string {
  return `Weatherglass Mutual · ${screen}`;
}

const VOID_ELEMENTS = new Set([
  'area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'param', 'source', 'track', 'wbr',
]);

const BOOLEAN_ATTRS = new Set([
  'checked', 'disabled', 'hidden', 'multiple', 'open', 'readonly', 'required', 'selected',
]);

export function escapeHtml(raw: string): string {
  return raw
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');
}

function camelToKebab(name: string): string {
  return name.replace(/[A-Z]/g, (ch) => `-${ch.toLowerCase()}`);
}

function styleObjectToCss(styleObj: Record<string, unknown>): string {
  const parts: string[] = [];
  for (const [k, v] of Object.entries(styleObj)) {
    if (v === null || v === undefined || v === false || v === '') continue;
    const prop = k.startsWith('--') ? k : camelToKebab(k);
    parts.push(`${prop}:${String(v)}`);
  }
  return parts.join(';');
}

function isVNode(node: unknown): node is VNode<Record<string, unknown>> {
  return typeof node === 'object' && node !== null && 'type' in node && 'props' in node;
}

export function renderNode(node: unknown): string {
  if (node === null || node === undefined || typeof node === 'boolean') {
    return '';
  }
  if (typeof node === 'string' || typeof node === 'number') {
    return escapeHtml(String(node));
  }
  if (Array.isArray(node)) {
    return node.map(renderNode).join('');
  }
  if (!isVNode(node)) {
    return escapeHtml(String(node));
  }

  const { type, props } = node;
  if (type === Fragment) {
    return renderNode(props.children);
  }
  if (typeof type === 'function') {
    const fn = type as (p: Record<string, unknown>) => unknown;
    return renderNode(fn(props));
  }
  if (typeof type !== 'string') {
    return '';
  }

  let attrs = '';
  for (const [rawKey, val] of Object.entries(props)) {
    if (
      rawKey === 'children' ||
      rawKey === 'key' ||
      rawKey === 'ref' ||
      (type === 'textarea' && rawKey === 'value') ||
      (type === 'select' && rawKey === 'value') ||
      typeof val === 'function' ||
      val === null ||
      val === undefined
    ) {
      continue;
    }
    const attrName =
      rawKey === 'className'
        ? 'class'
        : rawKey === 'htmlFor'
          ? 'for'
          : rawKey === 'tabIndex'
            ? 'tabindex'
            : rawKey;

    if (attrName === 'style' && typeof val === 'object') {
      const css = styleObjectToCss(val as Record<string, unknown>);
      if (css) attrs += ` style="${escapeHtml(css)}"`;
      continue;
    }
    if (BOOLEAN_ATTRS.has(attrName)) {
      if (val) attrs += ` ${attrName}`;
      continue;
    }
    if (typeof val === 'boolean') {
      if (attrName.startsWith('aria-') || attrName.startsWith('data-')) {
        attrs += ` ${attrName}="${String(val)}"`;
      } else if (val) {
        attrs += ` ${attrName}`;
      }
      continue;
    }
    attrs += ` ${attrName}="${escapeHtml(String(val))}"`;
  }

  if (VOID_ELEMENTS.has(type)) {
    return `<${type}${attrs}>`;
  }
  if (type === 'textarea') {
    const tv = typeof props.value === 'string' ? escapeHtml(props.value) : renderNode(props.children);
    return `<textarea${attrs}>${tv}</textarea>`;
  }
  return `<${type}${attrs}>${renderNode(props.children)}</${type}>`;
}

const STATIC_LIVE_STATE: LiveSandboxState = {
  connected: false,
  probing: true,
  sessionPresent: false,
  generation: 1,
  auditEntryCount: 0,
};

export function renderPageHtml(screen: ScreenKey, dataset: WorkbenchDataset | null): string {
  if (screen === 'inspector') {
    return renderNode(<InspectorView dataset={dataset} live={STATIC_LIVE_STATE} />);
  }
  if (screen === 'audit-log') {
    return renderNode(<AuditLogView dataset={dataset} live={STATIC_LIVE_STATE} />);
  }
  if (screen === 'method') {
    return renderNode(<MethodView dataset={dataset} live={STATIC_LIVE_STATE} />);
  }
  return renderNode(<OverviewView dataset={dataset} live={STATIC_LIVE_STATE} />);
}

export function renderAllScreens(dataset: WorkbenchDataset | null): Record<string, string> {
  const ov = renderPageHtml('overview', dataset);
  return {
    'index.html': ov,
    'overview.html': ov,
    'inspector.html': renderPageHtml('inspector', dataset),
    'audit-log.html': renderPageHtml('audit-log', dataset),
    'method.html': renderPageHtml('method', dataset),
  };
}

export function injectPrerenderedMarkup(
  templateHtml: string,
  markup: string,
  pins: WorkbenchPins,
): string {
    const metaTags = [
    '<link rel="icon" type="image/svg+xml" href="./favicon.svg" />',
    `<meta name="pii-workbench-dataset-sha256" content="${escapeHtml(pins.datasetSha256)}" />`,
    `<meta name="pii-latest-bundle-sha256" content="${escapeHtml(pins.latestSha256)}" />`,
  ].join('\n    ');
  return templateHtml
    .replace('</head>', () => `    ${metaTags}\n  </head>`)
    .replace('<div id="app"></div>', () => `<div id="app">${markup}</div>`);
}
