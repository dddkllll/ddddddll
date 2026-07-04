import { Card, CardContent, CardHeader, CardTitle, CardDescription } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Separator } from '@/components/ui/separator';
import { ScrollArea } from '@/components/ui/scroll-area';
import { FileText, CheckCircle, AlertCircle, Info, BookOpen, Shield, BarChart3 } from 'lucide-react';

interface AIReportViewerProps {
  report: any;
}

export function AIReportViewer({ report }: AIReportViewerProps) {
  if (!report) return null;

  // 判断报告是否成功生成
  const isSuccess = report.success !== false;

  // 获取AI分析内容
  const aiAnalysis = report.ai_analysis || report.aiAnalysis || '';

  // 获取原始数据
  const rawData = report.raw_data || report.rawData || {};

  // 获取检查清单
  const checklist = report.checklist || {};

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-3">
              <FileText className="w-6 h-6 text-primary" />
              <div>
                <CardTitle>AI安全性分析报告</CardTitle>
                <CardDescription>
                  {report.report_type || '分析报告'}
                </CardDescription>
              </div>
            </div>
            <Badge variant={isSuccess ? 'default' : 'destructive'}>
              {isSuccess ? '已生成' : '生成失败'}
            </Badge>
          </div>
        </CardHeader>
        <CardContent className="space-y-6">
          {/* 基本信息 */}
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
            {report.hash_function && (
              <div className="bg-muted p-3 rounded-lg">
                <div className="text-xs text-muted-foreground">哈希函数</div>
                <div className="font-medium">{report.hash_function}</div>
              </div>
            )}
            {rawData.steps && (
              <div className="bg-muted p-3 rounded-lg">
                <div className="text-xs text-muted-foreground">分析步数</div>
                <div className="font-medium">{rawData.steps} 步</div>
              </div>
            )}
            {rawData.hamming_weight !== undefined && (
              <div className="bg-muted p-3 rounded-lg">
                <div className="text-xs text-muted-foreground">汉明权重</div>
                <div className="font-medium">{rawData.hamming_weight}</div>
              </div>
            )}
            {rawData.block_size && (
              <div className="bg-muted p-3 rounded-lg">
                <div className="text-xs text-muted-foreground">字长</div>
                <div className="font-medium">{rawData.block_size} 位</div>
              </div>
            )}
          </div>

          <Separator />

          {/* AI分析内容 */}
          {aiAnalysis && (
            <div className="space-y-3">
              <div className="flex items-center gap-2">
                <BookOpen className="w-5 h-5 text-primary" />
                <h3 className="font-medium">AI分析</h3>
              </div>
              <ScrollArea className="h-[400px] w-full rounded-md border p-4">
                <div className="text-sm leading-relaxed whitespace-pre-wrap">
                  {aiAnalysis}
                </div>
              </ScrollArea>
            </div>
          )}

          {/* 检查清单 */}
          {Object.keys(checklist).length > 0 && (
            <>
              <Separator />
              <div className="space-y-3">
                <div className="flex items-center gap-2">
                  <CheckCircle className="w-5 h-5 text-primary" />
                  <h3 className="font-medium">分析检查清单</h3>
                </div>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  {checklist.collision_validity && (
                    <div className="flex items-start gap-2 bg-muted p-3 rounded-lg">
                      <Shield className="w-4 h-4 text-primary mt-0.5" />
                      <div>
                        <div className="text-sm font-medium">碰撞/路径有效性</div>
                        <div className="text-xs text-muted-foreground">{checklist.collision_validity}</div>
                      </div>
                    </div>
                  )}
                  {checklist.hw_interpretation && (
                    <div className="flex items-start gap-2 bg-muted p-3 rounded-lg">
                      <BarChart3 className="w-4 h-4 text-primary mt-0.5" />
                      <div>
                        <div className="text-sm font-medium">HW数值解读</div>
                        <div className="text-xs text-muted-foreground">{checklist.hw_interpretation}</div>
                      </div>
                    </div>
                  )}
                  {checklist.complexity_estimate && (
                    <div className="flex items-start gap-2 bg-muted p-3 rounded-lg">
                      <Info className="w-4 h-4 text-primary mt-0.5" />
                      <div>
                        <div className="text-sm font-medium">复杂度估算</div>
                        <div className="text-xs text-muted-foreground">{checklist.complexity_estimate}</div>
                      </div>
                    </div>
                  )}
                  {checklist.security_assessment && (
                    <div className="flex items-start gap-2 bg-muted p-3 rounded-lg">
                      <AlertCircle className="w-4 h-4 text-primary mt-0.5" />
                      <div>
                        <div className="text-sm font-medium">安全性评估</div>
                        <div className="text-xs text-muted-foreground">{checklist.security_assessment}</div>
                      </div>
                    </div>
                  )}
                </div>
              </div>
            </>
          )}

          {/* 原始数据 */}
          {Object.keys(rawData).length > 0 && (
            <>
              <Separator />
              <div className="space-y-3">
                <h3 className="font-medium">原始数据</h3>
                <div className="bg-muted p-3 rounded-lg">
                  <pre className="text-xs overflow-auto">
                    {JSON.stringify(rawData, null, 2)}
                  </pre>
                </div>
              </div>
            </>
          )}

          {/* 错误信息 */}
          {report.error && (
            <div className="bg-destructive/10 text-destructive p-4 rounded-lg">
              <div className="flex items-center gap-2">
                <AlertCircle className="w-5 h-5" />
                <span className="font-medium">错误</span>
              </div>
              <p className="text-sm mt-1">{report.error}</p>
            </div>
          )}

          {/* 结论 */}
          {report.conclusion && (
            <>
              <Separator />
              <div className="space-y-2">
                <h3 className="font-medium">结论</h3>
                <div className="bg-muted p-3 rounded-lg text-sm">
                  {report.conclusion}
                </div>
              </div>
            </>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
