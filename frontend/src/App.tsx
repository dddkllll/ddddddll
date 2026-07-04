import { useState } from 'react';
import { HashSelector } from './components/HashSelector';
import { OperationPanel } from './components/OperationPanel';
import { ResultDisplay } from './components/ResultDisplay';
import { AIReportViewer } from './components/AIReportViewer';
import { StatusIndicator } from './components/StatusIndicator';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Button } from '@/components/ui/button';
import { ChevronLeft, RefreshCw, Shield, Terminal, Cpu } from 'lucide-react';

function App() {
  const [selectedHash, setSelectedHash] = useState<string | null>(null);
  const [analysisResult, setAnalysisResult] = useState<any>(null);
  const [aiReport, setAiReport] = useState<any>(null);
  const [activeTab, setActiveTab] = useState('select');

  const handleHashSelect = (hashId: string) => {
    setSelectedHash(hashId);
    setAnalysisResult(null);
    setAiReport(null);
    setActiveTab('operation');
  };

  const handleResult = (result: any) => {
    setAnalysisResult(result);
    if (result.success) {
      setActiveTab('result');
    }
  };

  const handleGenerateReport = (report: any) => {
    setAiReport(report);
    if (report.success) {
      setActiveTab('report');
    }
  };

  const handleReset = () => {
    setSelectedHash(null);
    setAnalysisResult(null);
    setAiReport(null);
    setActiveTab('select');
  };

  const handleBack = () => {
    const tabOrder = ['select', 'operation', 'result', 'report'];
    const currentIndex = tabOrder.indexOf(activeTab);
    if (currentIndex > 0) {
      setActiveTab(tabOrder[currentIndex - 1]);
    }
  };

  return (
    <div className="min-h-screen bg-slate-50 dark:bg-slate-950">
      {/* Header - 深色简约风格 */}
      <header className="bg-slate-900 text-white border-b border-slate-800 sticky top-0 z-50">
        <div className="container mx-auto py-4 px-4 flex justify-between items-center">
          <div className="flex items-center gap-4">
            {activeTab !== 'select' && (
              <Button 
                variant="ghost" 
                size="icon" 
                onClick={handleBack} 
                className="shrink-0 text-slate-400 hover:text-white hover:bg-slate-800"
              >
                <ChevronLeft className="w-5 h-5" />
              </Button>
            )}
            
            {/* Logo区域 - 简约黑色风格 */}
            <div className="flex items-center gap-3">
              <div className="w-10 h-10 bg-gradient-to-br from-emerald-500 to-teal-600 rounded-lg flex items-center justify-center shadow-lg">
                <Cpu className="w-5 h-5 text-white" />
              </div>
              <div>
                <h1 className="text-lg font-semibold tracking-tight text-white">
                  Hash Analysis
                </h1>
                <p className="text-xs text-slate-400 font-mono">
                  MD-Differential
                </p>
              </div>
            </div>
          </div>
          
          <div className="flex items-center gap-3">
            <StatusIndicator />
            <Button 
              variant="ghost" 
              size="sm" 
              onClick={handleReset} 
              className="gap-1 text-slate-400 hover:text-white hover:bg-slate-800"
            >
              <RefreshCw className="w-4 h-4" />
              <span className="hidden sm:inline">重置</span>
            </Button>
          </div>
        </div>
      </header>

      <main className="container mx-auto py-8 px-4">
        <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-6">
          {/* 导航标签 */}
          <TabsList className="grid w-full max-w-2xl mx-auto grid-cols-4 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-1 rounded-lg">
            <TabsTrigger 
              value="select" 
              disabled={false}
              className="rounded-md data-[state=active]:bg-slate-900 data-[state=active]:text-white dark:data-[state=active]:bg-white dark:data-[state=active]:text-slate-900 transition-all text-sm"
            >
              <span className="hidden sm:inline">1. </span>选择哈希
            </TabsTrigger>
            <TabsTrigger 
              value="operation" 
              disabled={!selectedHash}
              className="rounded-md data-[state=active]:bg-slate-900 data-[state=active]:text-white dark:data-[state=active]:bg-white dark:data-[state=active]:text-slate-900 transition-all text-sm"
            >
              <span className="hidden sm:inline">2. </span>选择操作
            </TabsTrigger>
            <TabsTrigger 
              value="result" 
              disabled={!analysisResult}
              className="rounded-md data-[state=active]:bg-slate-900 data-[state=active]:text-white dark:data-[state=active]:bg-white dark:data-[state=active]:text-slate-900 transition-all text-sm"
            >
              <span className="hidden sm:inline">3. </span>查看结果
            </TabsTrigger>
            <TabsTrigger 
              value="report" 
              disabled={!aiReport}
              className="rounded-md data-[state=active]:bg-slate-900 data-[state=active]:text-white dark:data-[state=active]:bg-white dark:data-[state=active]:text-slate-900 transition-all text-sm"
            >
              <span className="hidden sm:inline">4. </span>AI报告
            </TabsTrigger>
          </TabsList>

          <TabsContent value="select" className="space-y-6 animate-in fade-in slide-in-from-bottom-4 duration-300">
            <div className="text-center space-y-2">
              <h2 className="text-2xl font-semibold text-slate-900 dark:text-white">选择哈希函数</h2>
              <p className="text-slate-500 dark:text-slate-400">请选择要分析的MD结构哈希函数</p>
            </div>
            <HashSelector
              selectedId={selectedHash}
              onSelect={handleHashSelect}
            />
          </TabsContent>

          <TabsContent value="operation" className="animate-in fade-in slide-in-from-bottom-4 duration-300">
            {selectedHash && (
              <OperationPanel
                hashName={selectedHash}
                onResult={handleResult}
              />
            )}
          </TabsContent>

          <TabsContent value="result" className="animate-in fade-in slide-in-from-bottom-4 duration-300">
            {analysisResult && (
              <ResultDisplay
                result={analysisResult}
                hashName={selectedHash}
                onGenerateReport={handleGenerateReport}
              />
            )}
          </TabsContent>

          <TabsContent value="report" className="animate-in fade-in slide-in-from-bottom-4 duration-300">
            {aiReport && <AIReportViewer report={aiReport} />}
          </TabsContent>
        </Tabs>
      </main>
    </div>
  );
}

export default App;
