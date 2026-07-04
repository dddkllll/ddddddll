import { Card, CardHeader, CardTitle, CardDescription } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Hash, FileCode } from 'lucide-react';

interface HashFunction {
  id: string;
  name: string;
  description: string;
  outputSize: number;
  isCdfOnly?: boolean;
}

// 完整功能支持的哈希函数
const FULL_SUPPORT_HASHES: HashFunction[] = [
  {
    id: 'sha256',
    name: 'SHA-256',
    description: '256位输出，64轮',
    outputSize: 256
  },
  {
    id: 'sha512',
    name: 'SHA-512',
    description: '512位输出，80轮',
    outputSize: 512
  },
  {
    id: 'ripemd128',
    name: 'RIPEMD-128',
    description: '128位输出，64轮双分支',
    outputSize: 128
  },
  {
    id: 'ripemd160',
    name: 'RIPEMD-160',
    description: '160位输出，80轮双分支',
    outputSize: 160
  }
];

// 仅CDF模式支持的哈希函数
const CDF_ONLY_HASHES: HashFunction[] = [
  {
    id: 'sha0',
    name: 'SHA-0',
    description: '160位',
    outputSize: 160,
    isCdfOnly: true
  },
  {
    id: 'sha1',
    name: 'SHA-1',
    description: '160位',
    outputSize: 160,
    isCdfOnly: true
  },
  {
    id: 'sm3',
    name: 'SM3',
    description: '256位国密',
    outputSize: 256,
    isCdfOnly: true
  },
  {
    id: 'has160',
    name: 'HAS-160',
    description: '160位',
    outputSize: 160,
    isCdfOnly: true
  }
];

interface HashSelectorProps {
  onSelect: (hashId: string) => void;
  selectedId?: string | null;
}

export function HashSelector({ onSelect, selectedId }: HashSelectorProps) {
  return (
    <div className="space-y-8">
      {/* 完整功能支持的哈希函数 */}
      <div className="space-y-4">
        <div className="flex items-center gap-2">
          <Hash className="w-5 h-5 text-primary" />
          <h3 className="text-sm font-medium">完整功能支持</h3>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          {FULL_SUPPORT_HASHES.map((hash) => (
            <Card
              key={hash.id}
              className={`cursor-pointer transition-all duration-300 hover:shadow-xl hover:scale-[1.02] border-2 ${
                selectedId === hash.id 
                  ? 'ring-2 ring-primary border-primary bg-primary/5 shadow-lg shadow-primary/20' 
                  : 'border-transparent hover:border-primary/30'
              }`}
              onClick={() => onSelect(hash.id)}
            >
              <CardHeader className="pb-4">
                <div className="flex items-start justify-between">
                  <CardTitle className="text-lg">{hash.name}</CardTitle>
                  <Badge variant="secondary" className="text-xs">
                    {hash.outputSize}位
                  </Badge>
                </div>
                <CardDescription className="text-sm">
                  {hash.description}
                </CardDescription>
              </CardHeader>
            </Card>
          ))}
        </div>
      </div>

      {/* CDF模式支持的哈希函数 */}
      <div className="space-y-4">
        <div className="flex items-center gap-2">
          <FileCode className="w-5 h-5 text-muted-foreground" />
          <h3 className="text-sm font-medium text-muted-foreground">CDF文件搜索支持</h3>
        </div>
        <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-8 gap-3">
          {CDF_ONLY_HASHES.map((hash) => (
            <Card
              key={hash.id}
              className={`cursor-pointer transition-all duration-300 hover:shadow-lg hover:scale-[1.02] border-2 ${
                selectedId === hash.id 
                  ? 'ring-2 ring-primary border-primary bg-primary/5' 
                  : 'border-transparent hover:border-primary/30'
              }`}
              onClick={() => onSelect(hash.id)}
            >
              <CardHeader className="p-3">
                <CardTitle className="text-sm text-center">{hash.name}</CardTitle>
                <CardDescription className="text-xs text-center">
                  {hash.outputSize}位
                </CardDescription>
              </CardHeader>
            </Card>
          ))}
        </div>
      </div>
    </div>
  );
}
