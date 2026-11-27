import { useEffect, useRef, useState } from 'react';
import type { AuditEvent } from '../types/api';

export type SseState = 'idle' | 'connecting' | 'live' | 'reconnecting';

export function useTaskStream(
  taskId: string | null,
  onEvent: (event: AuditEvent) => void,
  onStatusChange: () => void,
): SseState {
  const [state, setState] = useState<SseState>('idle');
  const onEventRef = useRef(onEvent);
  const onStatusRef = useRef(onStatusChange);
  onEventRef.current = onEvent;
  onStatusRef.current = onStatusChange;

  useEffect(() => {
    if (!taskId) {
      setState('idle');
      return;
    }

    setState('connecting');
    const es = new EventSource(`/api/tasks/${encodeURIComponent(taskId)}/stream`);

    es.onopen = () => setState('live');
    es.onerror = () => setState('reconnecting');

    es.addEventListener('snapshot', () => {
      setState('live');
    });

    es.addEventListener('audit', (msg) => {
      try {
        const parsed = JSON.parse((msg as MessageEvent).data) as AuditEvent;
        onEventRef.current(parsed);
      } catch {
        // ignore malformed chunk
      }
    });

    es.addEventListener('status', () => {
      onStatusRef.current();
    });

    return () => {
      es.close();
    };
  }, [taskId]);

  return state;
}
