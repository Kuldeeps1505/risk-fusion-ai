import { useState, useRef } from 'react';
import { toast } from 'sonner';
import { Upload, FileText, X, CheckCircle, AlertCircle, File } from 'lucide-react';
import { ingestLogFile } from '@/api/client';

interface UploadedFile {
  id: string;
  name: string;
  size: string;
  type: string;
  status: 'uploading' | 'parsing' | 'done' | 'error';
  events?: number;
  error?: string;
}

interface LogUploaderProps {
  onIngested?: () => void;
}

const ACCEPTED = '.csv,.json,.log,.txt,.pdf,.xml,.pcap,.evtx,.syslog';

const typeLabel: Record<string, string> = {
  csv: 'CSV',
  json: 'JSON',
  log: 'SYSLOG',
  txt: 'TEXT',
  pdf: 'PDF',
  xml: 'XML',
  pcap: 'PCAP',
  evtx: 'EVTX',
  syslog: 'SYSLOG',
};

function formatSize(bytes: number) {
  if (bytes < 1024) return bytes + ' B';
  if (bytes < 1048576) return (bytes / 1024).toFixed(1) + ' KB';
  return (bytes / 1048576).toFixed(1) + ' MB';
}

export function LogUploader({ onIngested }: LogUploaderProps) {
  const [files, setFiles] = useState<UploadedFile[]>([]);
  const [dragging, setDragging] = useState(false);
  const inputRef = useRef<HTMLInputElement>(null);

  const processFile = (file: File) => {
    const ext = file.name.split('.').pop()?.toLowerCase() || 'txt';
    const id = crypto.randomUUID();
    const entry: UploadedFile = {
      id,
      name: file.name,
      size: formatSize(file.size),
      type: typeLabel[ext] || ext.toUpperCase(),
      status: 'uploading',
    };
    setFiles((prev) => [entry, ...prev].slice(0, 10));

    (async () => {
      try {
        setFiles((prev) => prev.map((f) => (f.id === id ? { ...f, status: 'parsing' } : f)));
        const res = await ingestLogFile(file);
        setFiles((prev) =>
          prev.map((f) =>
            f.id === id
              ? {
                  ...f,
                  status: 'done',
                  events: res.events_indexed ?? res.events_parsed,
                }
              : f
          )
        );
        toast.success(`Ingested ${file.name}: ${res.events_indexed ?? res.events_parsed} events`);
        onIngested?.();
      } catch (e) {
        const msg = e instanceof Error ? e.message : 'Ingest failed';
        setFiles((prev) => prev.map((f) => (f.id === id ? { ...f, status: 'error', error: msg } : f)));
        toast.error(msg);
      }
    })();
  };

  const handleFiles = (fileList: FileList | null) => {
    if (!fileList) return;
    Array.from(fileList).forEach(processFile);
  };

  const removeFile = (fid: string) => {
    setFiles((prev) => prev.filter((f) => f.id !== fid));
  };

  return (
    <div className="bg-card rounded border border-border p-4">
      <div className="flex items-center gap-3 mb-2">
        <Upload className="h-3 w-3 text-primary" />
        <span className="text-xs font-semibold text-foreground uppercase tracking-wider">Log Ingestion</span>
        <span className="text-xs text-muted-foreground ml-auto">{files.filter((f) => f.status === 'done').length} processed</span>
      </div>

      <div
        className={`border border-dashed rounded p-5 text-center cursor-pointer transition-colors ${
          dragging ? 'border-primary bg-primary/5' : 'border-border hover:border-muted-foreground'
        }`}
        onDragOver={(e) => {
          e.preventDefault();
          setDragging(true);
        }}
        onDragLeave={() => setDragging(false)}
        onDrop={(e) => {
          e.preventDefault();
          setDragging(false);
          handleFiles(e.dataTransfer.files);
        }}
        onClick={() => inputRef.current?.click()}
        onKeyDown={() => {}}
        role="button"
        tabIndex={0}
      >
        <FileText className="h-4 w-4 text-muted-foreground mx-auto mb-1" />
        <p className="text-xs text-muted-foreground">
          Drop log files or <span className="text-primary">browse</span>
        </p>
        <p className="text-xs text-muted-foreground/60 mt-0.5">CSV · JSON · LOG · PDF · XML · PCAP · EVTX</p>
        <input ref={inputRef} type="file" accept={ACCEPTED} multiple className="hidden" onChange={(e) => handleFiles(e.target.files)} />
      </div>

      {files.length > 0 && (
        <div className="mt-2 space-y-2 max-h-[120px] overflow-y-auto">
          {files.map((f) => (
            <div key={f.id} className="flex items-center gap-3 text-xs px-2 py-1 rounded hover:bg-muted/30">
              <File className="h-3 w-3 text-muted-foreground flex-shrink-0" />
              <span className="font-mono text-foreground truncate flex-1">{f.name}</span>
              <span className="text-muted-foreground flex-shrink-0 w-10 text-right">{f.size}</span>
              <span className="font-mono text-primary/70 flex-shrink-0 w-8">{f.type}</span>
              {f.status === 'uploading' && <span className="text-severity-medium animate-pulse">uploading…</span>}
              {f.status === 'parsing' && <span className="text-primary animate-pulse">parsing…</span>}
              {f.status === 'done' && (
                <span className="flex items-center gap-0.5 text-severity-low">
                  <CheckCircle className="h-2.5 w-2.5" />
                  {f.events} evt
                </span>
              )}
              {f.status === 'error' && (
                <span className="flex items-center gap-0.5 text-severity-critical" title={f.error}>
                  <AlertCircle className="h-2.5 w-2.5" />
                  err
                </span>
              )}
              <button type="button" onClick={() => removeFile(f.id)} className="p-0.5 hover:bg-muted rounded">
                <X className="h-2.5 w-2.5 text-muted-foreground" />
              </button>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
