import { useState, useEffect } from 'react';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from '@/components/ui/card';
import { Label } from '@/components/ui/label';
import { Input } from '@/components/ui/input';
import { Progress } from '@/components/ui/progress';
import { Checkbox } from '@/components/ui/checkbox';
import { ArrowLeft, Search, FileCode, CheckCircle, GitBranch } from 'lucide-react';
import { apiFetch } from '@/lib/api';

interface OperationPanelProps {
  hashName: string;
  onResult: (result: any) => void;
}

// 哈希函数配置
// correctSteps 根据实际的 correct_dc_model_*.py 文件配置：
// - SHA-256: 只有 correct_dc_model_31_256.py → 仅31步支持correct验证
// - SHA-512: 有 correct_dc_model_28_512.py 和 correct_dc_model_31_512.py → 28/31步
type HashConfig = {
  name: string;
  hasDedicatedSearch: boolean;
  hasCdfSearch: boolean;
  hasCollision: boolean;
  hasCorrect: boolean;
  steps: number[];
  stepRange?: { min: number; max: number };
  cdfDefaultStep?: number;
  collisionSteps: number[];
  correctSteps: number[];
  hasBranches: boolean;
  branchSteps?: {
    left: number[];
    right: number[];
  };
  cdfOnly: boolean;
};

const HASH_CONFIG: Record<string, HashConfig> = {
  sha256: {
    name: 'SHA-256',
    hasDedicatedSearch: true,
    hasCdfSearch: true,
    hasCollision: true,
    hasCorrect: true,
    steps: [31, 36, 37],
    stepRange: { min: 1, max: 64 },
    cdfDefaultStep: 31,
    collisionSteps: [37],
    correctSteps: [31],    // 仅31步支持correct验证
    hasBranches: false,
    cdfOnly: false
  },
  sha512: {
    name: 'SHA-512',
    hasDedicatedSearch: true,
    hasCdfSearch: false,
    hasCollision: true,
    hasCorrect: true,
    steps: [28, 31],
    collisionSteps: [28],
    correctSteps: [28, 31],
    hasBranches: false,
    cdfOnly: false
  },
  ripemd128: {
    name: 'RIPEMD-128',
    hasDedicatedSearch: false,
    hasCdfSearch: true,
    hasCollision: true,
    hasCorrect: false,
    steps: [],
    stepRange: { min: 0, max: 48 },
    cdfDefaultStep: 46,
    collisionSteps: [46],
    correctSteps: [],
    hasBranches: true,
    branchSteps: { left: [], right: [] },
    cdfOnly: false
  },
  ripemd160: {
    name: 'RIPEMD-160',
    hasDedicatedSearch: true,
    hasCdfSearch: false,
    hasCollision: false,
    hasCorrect: false,
    steps: [],
    branchSteps: { left: [18], right: [22] },
    collisionSteps: [],
    correctSteps: [],
    hasBranches: true,
    cdfOnly: false
  },
  sha0: {
    name: 'SHA-0',
    hasDedicatedSearch: false,
    hasCdfSearch: true,
    hasCollision: false,
    hasCorrect: false,
    steps: [],
    stepRange: { min: 1, max: 80 },
    collisionSteps: [],
    correctSteps: [],
    hasBranches: false,
    cdfOnly: true
  },
  sha1: {
    name: 'SHA-1',
    hasDedicatedSearch: false,
    hasCdfSearch: true,
    hasCollision: false,
    hasCorrect: false,
    steps: [],
    stepRange: { min: 1, max: 80 },
    collisionSteps: [],
    correctSteps: [],
    hasBranches: false,
    cdfOnly: true
  },
  sm3: {
    name: 'SM3',
    hasDedicatedSearch: false,
    hasCdfSearch: true,
    hasCollision: false,
    hasCorrect: false,
    steps: [],
    stepRange: { min: 1, max: 64 },
    collisionSteps: [],
    correctSteps: [],
    hasBranches: false,
    cdfOnly: true
  },
  has160: {
    name: 'HAS-160',
    hasDedicatedSearch: false,
    hasCdfSearch: true,
    hasCollision: false,
    hasCorrect: false,
    steps: [],
    stepRange: { min: 1, max: 80 },
    collisionSteps: [],
    correctSteps: [],
    hasBranches: false,
    cdfOnly: true
  }
};

type WizardStep = 'method' | 'differential_steps' | 'cdf_config' | 'branch_select' | 'confirm';

export function OperationPanel({ hashName, onResult }: OperationPanelProps) {
  const config = HASH_CONFIG[hashName];
  
  const [wizardStep, setWizardStep] = useState<WizardStep>('method');
  const [selectedMethod, setSelectedMethod] = useState<string>('');
  const [selectedStep, setSelectedStep] = useState<number | null>(null);
  const [selectedBranch, setSelectedBranch] = useState<'left' | 'right'>('left');
  const [useCorrect, setUseCorrect] = useState(false);
  const [verifyCollision, setVerifyCollision] = useState(false);
  const [cdfSteps, setCdfSteps] = useState<number>(46);
  const [cdfPath, setCdfPath] = useState<string>('');
  
  const [loading, setLoading] = useState(false);
  const [progress, setProgress] = useState(0);
  const [status, setStatus] = useState('');

  // 重置状态当哈希函数改变时
  useEffect(() => {
    setWizardStep('method');
    setSelectedMethod('');
    setSelectedStep(null);
    setSelectedBranch('left');
    setUseCorrect(false);
    setVerifyCollision(false);
    const defaultCdfSteps = config.cdfDefaultStep ?? config.stepRange?.min ?? config.steps[0] ?? 46;
    setCdfSteps(defaultCdfSteps);
    setCdfPath(`./cipher/${hashName}.cdf`);
  }, [hashName, config]);

  const handleMethodSelect = (method: string) => {
    setSelectedMethod(method);
    
    if (method === 'differential_search') {
      if (config.hasBranches) {
        setWizardStep('branch_select');
      } else {
        setWizardStep('differential_steps');
      }
    } else if (method === 'cdf_search') {
      if (config.hasBranches) {
        setWizardStep('branch_select');
      } else {
        // CDF文件搜索不使用专用模型的固定步数列表。
        // 例如 SHA-256 专用搜索只支持 31/36/37，但 CDF 搜索应允许用户输入任意有效步数。
        setWizardStep('cdf_config');
      }
    }
  };

  const handleBranchSelect = (branch: 'left' | 'right') => {
    setSelectedBranch(branch);
    
    if (selectedMethod === 'differential_search') {
      setWizardStep('differential_steps');
    } else if (selectedMethod === 'cdf_search') {
      // CDF文件搜索始终进入参数配置页，不复用专用差分搜索的固定步数按钮。
      setWizardStep('cdf_config');
    }
  };

  const handleStepSelect = (step: number) => {
    setSelectedStep(step);
    
    // 修正：correct验证仅在差分路径搜索时考虑
    const canCorrect = selectedMethod === 'differential_search' && 
                       config.hasCorrect && 
                       config.correctSteps.includes(step);
    const canCollision = config.hasCollision && config.collisionSteps.includes(step);
    
    if (canCorrect || canCollision) {
      setWizardStep('confirm');
    } else {
      // 直接执行
      handleExecute(step);
    }
  };

  const getCurrentSteps = (): number[] => {
    if (config.branchSteps && selectedBranch) {
      return config.branchSteps[selectedBranch];
    }
    return config.steps;
  };

  // 检查当前选择的步数是否支持correct验证
  // 注意：仅在差分路径搜索模式下且步数在correctSteps中时才支持
  const isCorrectAvailable = (step: number | null): boolean => {
    if (step === null) return false;
    if (selectedMethod !== 'differential_search') return false; // 仅差分搜索支持correct
    return config.hasCorrect && config.correctSteps.includes(step);
  };

  const handleExecute = async (step: number = selectedStep!) => {
    setLoading(true);
    setProgress(10);
    setStatus('正在初始化...');

    try {
      let operation = selectedMethod;
      let params: any = {};

      if (selectedMethod === 'differential_search') {
        params.steps = step;
        if (config.hasBranches) {
          params.branch = selectedBranch;
        }
        // 如果使用correct验证且该步数支持（仅在差分搜索时）
        if (useCorrect && isCorrectAvailable(step)) {
          operation = 'correctness_verify';
        }
      } else if (selectedMethod === 'cdf_search') {
        const targetSteps = Number(step || cdfSteps);
        const range = config.stepRange;

        if (!Number.isFinite(targetSteps) || targetSteps <= 0) {
          throw new Error('请输入有效的 CDF 搜索步数');
        }

        if (range && (targetSteps < range.min || targetSteps > range.max)) {
          throw new Error(`CDF 搜索步数应在 ${range.min}-${range.max} 范围内`);
        }

        params.steps = targetSteps;
        const normalizedCdfPath = cdfPath.trim();
        if (normalizedCdfPath) {
          params.cipher_path = normalizedCdfPath;
        }

        if (config.hasBranches) {
          params.branch = selectedBranch;
        }
      }

      // 如果有碰撞验证
      if (verifyCollision && config.collisionSteps.includes(step || cdfSteps)) {
        setProgress(30);
        setStatus('正在执行差分路径搜索...');
        
        const diffResult = await apiFetch('/api/analyze', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            hash_name: hashName,
            operation,
            params
          })
        });
        
        setProgress(70);
        setStatus('正在执行碰撞验证...');
        
        const collisionResult = await apiFetch('/api/analyze', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            hash_name: hashName,
            operation: 'collision_verify',
            params: { steps: step || cdfSteps, branch: selectedBranch }
          })
        });
        
        setProgress(100);
        setStatus('分析完成');
        
        onResult({
          success: diffResult.success && collisionResult.success,
          differentialResult: diffResult,
          collisionResult: collisionResult,
          message: `差分搜索${diffResult.success ? '成功' : '失败'}，碰撞验证${collisionResult.success ? '成功' : '失败'}`
        });
      } else {
        // 单一操作
        setProgress(50);
        setStatus('正在执行分析...');
        
        const result = await apiFetch('/api/analyze', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            hash_name: hashName,
            operation,
            params
          })
        });
        
        setProgress(100);
        setStatus('分析完成');
        onResult(result);
      }
    } catch (error) {
      setStatus('分析失败: ' + (error as Error).message);
      onResult({ success: false, error: (error as Error).message });
    } finally {
      setLoading(false);
    }
  };

  const renderMethodSelection = () => (
    <Card className="border-0 shadow-xl bg-white/80 dark:bg-slate-950/80 backdrop-blur-sm">
      <CardHeader className="text-center">
        <CardTitle className="text-xl">选择分析方法</CardTitle>
        <CardDescription>请选择您要执行的分析类型</CardDescription>
      </CardHeader>
      <CardContent>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {/* 专用差分路径搜索 */}
          {config.hasDedicatedSearch && (
            <Card 
              className="cursor-pointer hover:border-primary hover:shadow-lg transition-all border-2 border-transparent"
              onClick={() => handleMethodSelect('differential_search')}
            >
              <CardHeader>
                <div className="flex items-center gap-3">
                  <div className="w-12 h-12 bg-primary/10 rounded-xl flex items-center justify-center">
                    <Search className="w-6 h-6 text-primary" />
                  </div>
                  <div>
                    <CardTitle className="text-base">差分路径搜索</CardTitle>
                    <CardDescription className="text-xs">
                      专用差分路径搜索算法
                    </CardDescription>
                  </div>
                </div>
              </CardHeader>
            </Card>
          )}
          
          {/* CDF文件搜索 */}
          {config.hasCdfSearch && (
            <Card 
              className="cursor-pointer hover:border-primary hover:shadow-lg transition-all border-2 border-transparent"
              onClick={() => handleMethodSelect('cdf_search')}
            >
              <CardHeader>
                <div className="flex items-center gap-3">
                  <div className="w-12 h-12 bg-primary/10 rounded-xl flex items-center justify-center">
                    <FileCode className="w-6 h-6 text-primary" />
                  </div>
                  <div>
                    <CardTitle className="text-base">CDF文件搜索</CardTitle>
                    <CardDescription className="text-xs">
                      通过CDF描述文件进行通用搜索，可手动输入步数
                    </CardDescription>
                  </div>
                </div>
              </CardHeader>
            </Card>
          )}
        </div>
      </CardContent>
    </Card>
  );

  const renderBranchSelection = () => (
    <Card className="border-0 shadow-xl bg-white/80 dark:bg-slate-950/80 backdrop-blur-sm">
      <CardHeader>
        <div className="flex items-center gap-2">
          <Button variant="ghost" size="icon" onClick={() => setWizardStep('method')}>
            <ArrowLeft className="w-5 h-5" />
          </Button>
          <div>
            <CardTitle>选择分支</CardTitle>
            <CardDescription>{config.name} 采用双分支并行结构</CardDescription>
          </div>
        </div>
      </CardHeader>
      <CardContent>
        <div className="grid grid-cols-2 gap-4">
          <Card 
            className={`cursor-pointer transition-all border-2 ${selectedBranch === 'left' ? 'border-primary bg-primary/5' : 'border-transparent hover:border-primary/50'}`}
            onClick={() => handleBranchSelect('left')}
          >
            <CardHeader className="text-center">
              <div className="w-16 h-16 bg-primary/10 rounded-2xl flex items-center justify-center mx-auto mb-3">
                <GitBranch className="w-8 h-8 text-primary" />
              </div>
              <CardTitle className="text-lg">左分支</CardTitle>
              <CardDescription className="text-xs">
                Left Branch
              </CardDescription>
            </CardHeader>
          </Card>
          
          <Card 
            className={`cursor-pointer transition-all border-2 ${selectedBranch === 'right' ? 'border-primary bg-primary/5' : 'border-transparent hover:border-primary/50'}`}
            onClick={() => handleBranchSelect('right')}
          >
            <CardHeader className="text-center">
              <div className="w-16 h-16 bg-primary/10 rounded-2xl flex items-center justify-center mx-auto mb-3">
                <GitBranch className="w-8 h-8 text-primary" />
              </div>
              <CardTitle className="text-lg">右分支</CardTitle>
              <CardDescription className="text-xs">
                Right Branch
              </CardDescription>
            </CardHeader>
          </Card>
        </div>
      </CardContent>
    </Card>
  );

  const renderStepSelection = () => {
    const currentSteps = getCurrentSteps();
    const isCdfMode = selectedMethod === 'cdf_search';
    
    return (
      <Card className="border-0 shadow-xl bg-white/80 dark:bg-slate-950/80 backdrop-blur-sm">
        <CardHeader>
          <div className="flex items-center gap-2">
            <Button variant="ghost" size="icon" onClick={() => {
              if (config.hasBranches) {
                setWizardStep('branch_select');
              } else {
                setWizardStep('method');
              }
            }}>
              <ArrowLeft className="w-5 h-5" />
            </Button>
            <div>
              <CardTitle>选择搜索步数</CardTitle>
              <CardDescription>
                {config.hasBranches && `${selectedBranch === 'left' ? '左' : '右'}分支 - `}
                {isCdfMode ? 'CDF文件搜索' : '差分路径搜索'}
              </CardDescription>
            </div>
          </div>
        </CardHeader>
        <CardContent>
          <div className={`grid gap-4 ${currentSteps.length <= 4 ? 'grid-cols-2 md:grid-cols-4' : 'grid-cols-3 md:grid-cols-6'}`}>
            {currentSteps.map((step) => (
              <Card 
                key={step}
                className="cursor-pointer hover:border-primary hover:shadow-lg transition-all border-2 border-transparent"
                onClick={() => handleStepSelect(step)}
              >
                <CardHeader className="text-center py-6">
                  <div className="text-3xl font-bold text-primary">{step}</div>
                  <CardDescription className="text-xs mt-1">步</CardDescription>
                  {/* 标记支持correct验证的步数（仅在差分搜索模式下显示标记） */}
                  {!isCdfMode && config.correctSteps.includes(step) && (
                    <div className="text-xs text-primary mt-1">✓ correct</div>
                  )}
                </CardHeader>
              </Card>
            ))}
          </div>
        </CardContent>
      </Card>
    );
  };

  const renderCdfConfig = () => {
    const isCollisionStep = config.collisionSteps.includes(cdfSteps);
    
    return (
      <Card className="border-0 shadow-xl bg-white/80 dark:bg-slate-950/80 backdrop-blur-sm">
        <CardHeader>
          <div className="flex items-center gap-2">
            <Button variant="ghost" size="icon" onClick={() => {
              if (config.hasBranches) {
                setWizardStep('branch_select');
              } else {
                setWizardStep('method');
              }
            }}>
              <ArrowLeft className="w-5 h-5" />
            </Button>
            <div>
              <CardTitle>CDF文件搜索配置</CardTitle>
              <CardDescription>
                {config.hasBranches && `${selectedBranch === 'left' ? '左' : '右'}分支 - `}
                配置搜索参数
              </CardDescription>
            </div>
          </div>
        </CardHeader>
        <CardContent className="space-y-6">
          <div className="space-y-2">
            <Label>搜索步数</Label>
            <Input
              type="number"
              value={cdfSteps}
              min={config.stepRange?.min || 1}
              max={config.stepRange?.max || 80}
              onChange={(e) => {
                const val = parseInt(e.target.value) || 0;
                setCdfSteps(val);
              }}
              placeholder="输入步数"
              className="text-lg"
            />
            <p className="text-sm text-muted-foreground">
              {config.stepRange 
                ? `CDF 搜索支持 ${config.stepRange.min}-${config.stepRange.max} 步；这里不会受专用搜索的固定步数限制。`
                : '输入要搜索的步数'
              }
            </p>

            {config.steps.length > 0 && (
              <div className="flex flex-wrap gap-2 pt-2">
                <span className="text-xs text-muted-foreground self-center">常用专用步数：</span>
                {config.steps.map((step) => (
                  <Button
                    key={step}
                    type="button"
                    variant="outline"
                    size="sm"
                    onClick={() => setCdfSteps(step)}
                  >
                    {step}步
                  </Button>
                ))}
              </div>
            )}
          </div>

          <div className="space-y-2">
            <Label>CDF文件路径</Label>
            <Input
              value={cdfPath}
              onChange={(e) => setCdfPath(e.target.value)}
              placeholder={`./cipher/${hashName}.cdf`}
              className="font-mono text-sm"
            />
            <p className="text-sm text-muted-foreground">
              默认使用后端项目目录下的 <span className="font-mono">./cipher/{hashName}.cdf</span>。如果你的 CDF 文件名不同，可以在这里填写相对路径或绝对路径。
            </p>
          </div>
          
          {/* 碰撞验证选项 */}
          {isCollisionStep && (
            <div className="flex items-center space-x-3 bg-primary/5 border border-primary/20 p-4 rounded-xl">
              <Checkbox 
                id="collision" 
                checked={verifyCollision}
                onCheckedChange={(checked) => setVerifyCollision(checked as boolean)}
              />
              <Label htmlFor="collision" className="cursor-pointer text-sm">
                同时验证 {cdfSteps} 步碰撞对
              </Label>
            </div>
          )}
          
          <Button 
            onClick={() => handleExecute(cdfSteps)} 
            disabled={loading} 
            className="w-full"
            size="lg"
          >
            {loading ? '分析中...' : '开始CDF搜索'}
          </Button>
        </CardContent>
      </Card>
    );
  };

  const renderConfirm = () => {
    // 修正：correct验证仅在差分路径搜索模式下且步数支持时才显示
    const canCorrect = selectedMethod === 'differential_search' && 
                       selectedStep !== null && 
                       config.hasCorrect && 
                       config.correctSteps.includes(selectedStep);
    
    const canCollision = selectedStep !== null && 
                         config.hasCollision && 
                         config.collisionSteps.includes(selectedStep);
    
    return (
      <Card className="border-0 shadow-xl bg-white/80 dark:bg-slate-950/80 backdrop-blur-sm">
        <CardHeader>
          <div className="flex items-center gap-2">
            <Button variant="ghost" size="icon" onClick={() => setWizardStep('differential_steps')}>
              <ArrowLeft className="w-5 h-5" />
            </Button>
            <div>
              <CardTitle>确认操作</CardTitle>
              <CardDescription>
                {config.hasBranches && `${selectedBranch === 'left' ? '左' : '右'}分支 - `}
                已选择 {selectedStep} 步
                {selectedMethod === 'differential_search' ? '差分路径搜索' : 'CDF文件搜索'}
              </CardDescription>
            </div>
          </div>
        </CardHeader>
        <CardContent className="space-y-6">
          {/* Correct验证选项 - 仅当差分搜索 + 特定步数时显示 */}
          {canCorrect && (
            <div className="flex items-center space-x-3 bg-muted p-4 rounded-xl">
              <Checkbox 
                id="correct" 
                checked={useCorrect}
                onCheckedChange={(checked) => setUseCorrect(checked as boolean)}
              />
              <div className="flex-1">
                <Label htmlFor="correct" className="cursor-pointer text-sm font-medium">
                  使用 correct 函数验证
                </Label>
                <p className="text-xs text-muted-foreground mt-1">
                  {config.name} {selectedStep}步支持correct验证
                </p>
              </div>
            </div>
          )}
          
          {/* 碰撞验证选项 */}
          {canCollision && (
            <div className="flex items-center space-x-3 bg-primary/5 border border-primary/20 p-4 rounded-xl">
              <Checkbox 
                id="collision" 
                checked={verifyCollision}
                onCheckedChange={(checked) => setVerifyCollision(checked as boolean)}
              />
              <Label htmlFor="collision" className="cursor-pointer text-sm">
                同时验证 {selectedStep} 步碰撞对
              </Label>
            </div>
          )}
          
          <Button onClick={() => handleExecute()} disabled={loading} className="w-full" size="lg">
            {loading ? '分析中...' : (
              <>
                <CheckCircle className="w-4 h-4 mr-2" />
                开始分析
              </>
            )}
          </Button>
        </CardContent>
      </Card>
    );
  };

  return (
    <div className="space-y-6 max-w-3xl mx-auto">
      {wizardStep === 'method' && renderMethodSelection()}
      {wizardStep === 'branch_select' && renderBranchSelection()}
      {wizardStep === 'differential_steps' && renderStepSelection()}
      {wizardStep === 'cdf_config' && renderCdfConfig()}
      {wizardStep === 'confirm' && renderConfirm()}

      {loading && (
        <Card className="border-0 shadow-lg bg-white/80 dark:bg-slate-950/80 backdrop-blur-sm p-6">
          <div className="space-y-4">
            <Progress value={progress} className="h-2" />
            <p className="text-sm text-center text-muted-foreground">{status}</p>
          </div>
        </Card>
      )}
    </div>
  );
}

