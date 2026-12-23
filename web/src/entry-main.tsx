import { render } from 'preact';
import { loadWorkbench } from './load-workbench.ts';
import { AuditLogApp } from './pages/AuditLogApp.tsx';
import { InspectorApp } from './pages/InspectorApp.tsx';
import { MethodView } from './pages/MethodApp.tsx';
import { OverviewApp } from './pages/OverviewApp.tsx';
import './styles/workbench.css';
import type { ScreenKey } from './types.ts';

async function bootstrap(): Promise<void> {
  if (typeof document === 'undefined') return;
  const root = document.getElementById('app');
  if (!root || !globalThis.crypto?.subtle) {
    return;
  }
  const rawPage = document.body.dataset.page ?? 'overview';
  const page: ScreenKey =
    rawPage === 'inspector' || rawPage === 'audit-log' || rawPage === 'method'
      ? rawPage
      : 'overview';

  const loaded = await loadWorkbench();
  const props = {
    dataset: loaded.dataset,
    live: loaded.live,
    integrityError: loaded.integrityError,
  };
  if (page === 'inspector') {
    render(<InspectorApp {...props} />, root);
  } else if (page === 'audit-log') {
    render(<AuditLogApp {...props} />, root);
  } else if (page === 'method') {
    render(<MethodView {...props} />, root);
  } else {
    render(<OverviewApp {...props} />, root);
  }
}

void bootstrap();
