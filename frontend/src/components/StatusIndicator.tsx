import { useEffect, useState } from 'react';
import { Badge } from '@/components/ui/badge';
import { apiFetch } from '@/lib/api';

interface AIStatus {
  available: boolean;
  message: string;
}

export function StatusIndicator() {
  const [aiStatus, setAiStatus] = useState<AIStatus | null>(null);

  useEffect(() => {
    apiFetch('/api/ai-status')
      .then(data => setAiStatus(data))
      .catch(() => {
        setAiStatus({ available: false, message: '无法连接' });
      });
  }, []);

  return (
    <div className="flex items-center gap-2">
      <span className="text-sm text-muted-foreground">AI服务:</span>
      {aiStatus ? (
        <Badge variant={aiStatus.available ? 'default' : 'destructive'}>
          {aiStatus.available ? '✓ 可用' : '✗ 不可用'}
        </Badge>
      ) : (
        <Badge variant="outline">检查中...</Badge>
      )}
    </div>
  );
}
