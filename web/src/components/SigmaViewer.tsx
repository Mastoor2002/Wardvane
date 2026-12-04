"use client";

import { useState } from "react";

interface Props {
  sigmaYaml: string;
  alertId: string;
}

export default function SigmaViewer({ sigmaYaml, alertId }: Props) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    await navigator.clipboard.writeText(sigmaYaml);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const handleDownload = () => {
    const blob = new Blob([sigmaYaml], { type: "text/yaml" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `sigma-${alertId}.yml`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="rounded border border-slate-700 bg-slate-950">
      <div className="flex items-center justify-between border-b border-slate-700 px-4 py-2">
        <span className="text-xs font-semibold text-slate-400 uppercase tracking-wider">
          Sigma Detection Rule
        </span>
        <div className="flex gap-2">
          <button
            onClick={handleCopy}
            className="rounded px-3 py-1 text-xs font-medium bg-slate-700 hover:bg-slate-600 text-slate-200 transition-colors"
          >
            {copied ? "Copied!" : "Copy"}
          </button>
          <button
            onClick={handleDownload}
            className="rounded px-3 py-1 text-xs font-medium bg-blue-800 hover:bg-blue-700 text-blue-100 transition-colors"
          >
            Download .yml
          </button>
        </div>
      </div>
      <pre className="overflow-x-auto p-4 text-xs leading-relaxed text-slate-300 font-mono whitespace-pre">
        {sigmaYaml}
      </pre>
    </div>
  );
}
