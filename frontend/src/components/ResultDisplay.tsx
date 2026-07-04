import { useState } from 'react';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { FileText, ExternalLink, Download, FileCheck } from 'lucide-react';
import { apiFetch, apiUrl } from '@/lib/api';

interface ResultDisplayProps {
  result: any;
  hashName: string | null;
  onGenerateReport: (report: any) => void;
}

export function ResultDisplay({ result, hashName, onGenerateReport }: ResultDisplayProps) {
  const [generating, setGenerating] = useState(false);
  const [fileError, setFileError] = useState<string | null>(null);

  const handleGenerateReport = async () => {
    if (!hashName) return;

    setGenerating(true);
    try {
      const report = await apiFetch('/api/report', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          hash_name: hashName,
          operation: 'differential_search',
          result
        })
      });
      onGenerateReport(report);
    } catch (error) {
      console.error('生成报告失败:', error);
    } finally {
      setGenerating(false);
    }
  };

  // 获取结果文件路径
  const getResultFilePath = () => {
    if (result.result_path) {
      return result.result_path;
    }
    if (result.result_file) {
      return result.result_file;
    }
    if (result.differentialResult?.result_path) {
      return result.differentialResult.result_path;
    }
    if (result.differentialResult?.result_file) {
      return result.differentialResult.result_file;
    }
    return null;
  };

  // 获取碰撞结果文件路径
  const getCollisionFilePath = () => {
    if (result.collisionResult?.result_path) {
      return result.collisionResult.result_path;
    }
    if (result.collisionResult?.result_file) {
      return result.collisionResult.result_file;
    }
    return null;
  };

  // 构建文件URL
  const getFileUrl = (filePath: string, download = false) => {
    const suffix = download ? '&download=1' : '';
    return apiUrl(`/api/file?path=${encodeURIComponent(filePath)}${suffix}`);
  };

  const getSuggestedFileName = (filePath: string) => {
    const normalized = filePath.replace(/\\/g, '/');
    return normalized.split('/').filter(Boolean).pop() || 'result.txt';
  };

  const getErrorMessageFromResponse = async (response: Response) => {
    const contentType = response.headers.get('content-type') ?? '';

    if (contentType.includes('application/json')) {
      const data = await response.json();
      const searched = Array.isArray(data.searched) && data.searched.length > 0
        ? `；已搜索: ${data.searched.slice(0, 3).join(' | ')}`
        : '';
      const message = data.error || data.message || `${response.status} ${response.statusText}`;
      return `${message}${searched}`;
    }

    const text = await response.text();
    return text || `${response.status} ${response.statusText}`;
  };

  const fetchFileBlob = async (filePath: string, download = false) => {
    const response = await fetch(getFileUrl(filePath, download));
    if (!response.ok) {
      throw new Error(await getErrorMessageFromResponse(response));
    }
    return response.blob();
  };

  const fetchFileArrayBuffer = async (filePath: string) => {
    const response = await fetch(getFileUrl(filePath, false));
    if (!response.ok) {
      throw new Error(await getErrorMessageFromResponse(response));
    }

    const contentType = response.headers.get('content-type') ?? '';
    const buffer = await response.arrayBuffer();

    return { buffer, contentType };
  };

  const countReplacementChars = (text: string) => {
    return (text.match(/\uFFFD/g) || []).length;
  };

  const decodeResultText = (buffer: ArrayBuffer) => {
    // 优先按 UTF-8 解码；如果文件实际是 GBK/GB18030，再兜底尝试 GB18030
    const utf8Text = new TextDecoder('utf-8').decode(buffer);

    try {
      // 现代 Chromium 支持 gb18030。旧浏览器如果不支持，会进入 catch。
      const gbText = new TextDecoder('gb18030').decode(buffer);
      return countReplacementChars(gbText) < countReplacementChars(utf8Text) ? gbText : utf8Text;
    } catch {
      return utf8Text;
    }
  };

  const escapeHtml = (value: string) => {
    return value
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  };

  const openTextInNewTab = (text: string, title: string) => {
    const html = `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <title>${escapeHtml(title)}</title>
  <style>
    body {
      margin: 0;
      padding: 24px;
      font-family: Consolas, "Microsoft YaHei", "PingFang SC", monospace;
      background: #ffffff;
      color: #111827;
    }
    pre {
      white-space: pre-wrap;
      word-break: break-word;
      line-height: 1.6;
      font-size: 14px;
    }
  </style>
</head>
<body>
  <pre>${escapeHtml(text)}</pre>
</body>
</html>`;

    const objectUrl = URL.createObjectURL(new Blob([html], { type: 'text/html;charset=utf-8' }));
    const link = document.createElement('a');
    link.href = objectUrl;
    link.target = '_blank';
    link.rel = 'noopener noreferrer';
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(objectUrl), 60_000);
  };

  const handleViewFile = async (filePath: string) => {
    setFileError(null);
    try {
      const { buffer, contentType } = await fetchFileArrayBuffer(filePath);

      if (
        contentType.includes('text/') ||
        contentType.includes('json') ||
        /\.(txt|log|cvc|stp|out|json|csv)$/i.test(filePath)
      ) {
        const text = decodeResultText(buffer);
        openTextInNewTab(text, getSuggestedFileName(filePath));
        return;
      }

      const objectUrl = URL.createObjectURL(new Blob([buffer], { type: contentType || 'application/octet-stream' }));
      const link = document.createElement('a');
      link.href = objectUrl;
      link.target = '_blank';
      link.rel = 'noopener noreferrer';
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.setTimeout(() => URL.revokeObjectURL(objectUrl), 60_000);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      setFileError(`查看文件失败：${message}`);
      console.error('查看文件失败:', error);
    }
  };

  const handleDownloadFile = async (filePath: string) => {
    setFileError(null);
    try {
      const blob = await fetchFileBlob(filePath, true);
      const objectUrl = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = objectUrl;
      link.download = getSuggestedFileName(filePath);
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.setTimeout(() => URL.revokeObjectURL(objectUrl), 60_000);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      setFileError(`下载文件失败：${message}`);
      console.error('下载文件失败:', error);
    }
  };

  const isRipeMd128RouteRoundCountMislabel = (source: any) => {
    if (!source || source.hamming_weight === undefined || source.steps === undefined) {
      return false;
    }

    const normalizedHash = (hashName ?? '').toLowerCase().replace(/[-_\s]/g, '');
    const resultPath = String(source.result_path ?? source.result_file ?? '').toLowerCase();
    const message = String(source.message ?? '');
    const sameAsSteps = Number(source.hamming_weight) === Number(source.steps);

    return (
      normalizedHash === 'ripemd128' &&
      sameAsSteps &&
      (
        resultPath.includes('ripemd128_hash_r') ||
        message.includes('碰撞路线') ||
        source.result_type === 'collision_route'
      )
    );
  };

  const getMetricInfoFrom = (source: any): { value: any; label: string } | null => {
    if (!source) return null;

    if (source.metric_value !== undefined) {
      return {
        value: source.metric_value,
        label: source.metric_label || source.objective_name || '路径指标',
      };
    }

    if (source.objective_value !== undefined) {
      return {
        value: source.objective_value,
        label: source.objective_name || '路径指标',
      };
    }

    if (source.hamming_weight !== undefined && !isRipeMd128RouteRoundCountMislabel(source)) {
      return {
        value: source.hamming_weight,
        label: '汉明权重',
      };
    }

    return null;
  };

  const metricInfo = getMetricInfoFrom(result) ?? getMetricInfoFrom(result.differentialResult);
  const differentialMetricInfo = getMetricInfoFrom(result.differentialResult);
  const stepValue = result.steps ?? result.differentialResult?.steps ?? result.collisionResult?.steps;

  const resultFilePath = getResultFilePath();
  const collisionFilePath = getCollisionFilePath();

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <div className="flex items-center justify-between">
            <CardTitle>分析结果</CardTitle>
            <Badge variant={result.success ? 'default' : 'destructive'}>
              {result.success ? '成功' : '失败'}
            </Badge>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          {/* 指标和步数显示。注意：RIPEMD-128 的 46 是路线/步数，不是汉明权重。 */}
          {(metricInfo || stepValue !== undefined) && (
            <div className={`grid ${metricInfo ? 'grid-cols-3' : 'grid-cols-2'} gap-4`}>
              {metricInfo && (
                <div className="bg-muted p-4 rounded-lg text-center">
                  <div className="text-2xl font-bold">
                    {metricInfo.value}
                  </div>
                  <div className="text-sm text-muted-foreground">{metricInfo.label}</div>
                </div>
              )}
              <div className="bg-muted p-4 rounded-lg text-center">
                <div className="text-2xl font-bold">
                  {stepValue ?? '-'}
                </div>
                <div className="text-sm text-muted-foreground">步数/轮数</div>
              </div>
              <div className="bg-muted p-4 rounded-lg text-center">
                <div className="text-2xl font-bold">{result.success ? '✓' : '✗'}</div>
                <div className="text-sm text-muted-foreground">状态</div>
              </div>
            </div>
          )}

          {/* 消息显示 */}
          {result.message && (
            <div className="text-sm bg-muted p-3 rounded-lg">
              <span className="font-medium">消息:</span> {result.message}
            </div>
          )}

          {/* 文件访问错误 */}
          {fileError && (
            <div className="text-sm text-destructive bg-destructive/10 p-3 rounded-lg break-all">
              <span className="font-medium">文件访问错误:</span> {fileError}
            </div>
          )}

          {/* 结果文件链接 */}
          {resultFilePath && (
            <div className="space-y-2">
              <h4 className="text-sm font-medium">结果文件</h4>
              <div className="flex items-center gap-2 flex-wrap">
                <Button type="button" onClick={() => handleViewFile(resultFilePath)}>
                  <FileText className="w-4 h-4 mr-2" />
                  查看结果文件
                  <ExternalLink className="w-3 h-3 ml-2" />
                </Button>
                <Button type="button" variant="outline" onClick={() => handleDownloadFile(resultFilePath)}>
                  <Download className="w-4 h-4 mr-2" />
                  下载
                </Button>
              </div>
              <p className="text-xs text-muted-foreground font-mono break-all">
                {resultFilePath}
              </p>
            </div>
          )}

          {/* 碰撞结果文件链接 */}
          {collisionFilePath && (
            <div className="space-y-2">
              <h4 className="text-sm font-medium">碰撞验证结果</h4>
              <div className="flex items-center gap-2 flex-wrap">
                <Button type="button" onClick={() => handleViewFile(collisionFilePath)}>
                  <FileCheck className="w-4 h-4 mr-2" />
                  查看碰撞结果
                  <ExternalLink className="w-3 h-3 ml-2" />
                </Button>
                <Button type="button" variant="outline" onClick={() => handleDownloadFile(collisionFilePath)}>
                  <Download className="w-4 h-4 mr-2" />
                  下载
                </Button>
              </div>
              <p className="text-xs text-muted-foreground font-mono break-all">
                {collisionFilePath}
              </p>
            </div>
          )}

          {/* 错误显示 */}
          {result.error && (
            <div className="text-sm text-destructive bg-destructive/10 p-3 rounded-lg">
              <span className="font-medium">错误:</span> {result.error}
            </div>
          )}

          {/* 详细结果展示 */}
          {result.differentialResult && (
            <div className="space-y-2">
              <h4 className="text-sm font-medium">差分搜索结果</h4>
              <div className="bg-muted p-3 rounded-lg text-sm space-y-1">
                <p>
                  <span className="font-medium">成功:</span>{' '}
                  {result.differentialResult.success ? '✓' : '✗'}
                </p>
                {differentialMetricInfo && (
                  <p>
                    <span className="font-medium">{differentialMetricInfo.label}:</span>{' '}
                    {differentialMetricInfo.value}
                  </p>
                )}
                {result.differentialResult.message && (
                  <p>
                    <span className="font-medium">消息:</span>{' '}
                    {result.differentialResult.message}
                  </p>
                )}
              </div>
            </div>
          )}

          {result.collisionResult && (
            <div className="space-y-2">
              <h4 className="text-sm font-medium">碰撞验证结果</h4>
              <div className="bg-muted p-3 rounded-lg text-sm space-y-1">
                <p>
                  <span className="font-medium">成功:</span>{' '}
                  {result.collisionResult.success ? '✓' : '✗'}
                </p>
                {result.collisionResult.message && (
                  <p>
                    <span className="font-medium">消息:</span>{' '}
                    {result.collisionResult.message}
                  </p>
                )}
              </div>
            </div>
          )}
        </CardContent>
      </Card>

      {result.success && (
        <Button
          onClick={handleGenerateReport}
          disabled={generating}
          className="w-full"
        >
          {generating ? '生成中...' : '生成AI安全性报告'}
        </Button>
      )}
    </div>
  );
}
