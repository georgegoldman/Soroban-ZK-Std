"use client";

import React, { useMemo, useState } from 'react';
import {
  CheckCircle2,
  XCircle,
  Copy,
  Check,
  Download,
  Terminal,
  FileCode2,
  Sparkles,
  Binary,
  AlertTriangle,
} from 'lucide-react';
import { validateSnarkJsBundle, ValidationBadge } from './bn254';
import {
  generateCargoToml,
  generateLibRs,
  generateStellarCli,
  serializeProofHex,
} from './codegen';
import { PLAYGROUND_SAMPLES, PlaygroundSample } from './samples';

type InputTab = 'vk' | 'proof' | 'public';
type OutputTab = 'lib_rs' | 'cargo_toml' | 'proof_hex' | 'cli';

function BadgeList({ badges }: { badges: ValidationBadge[] }) {
  if (badges.length === 0) return null;

  return (
    <div className="space-y-1.5 mt-3">
      {badges.map((badge, idx) => {
        const isError = badge.severity === 'error';
        const isWarning = badge.severity === 'warning';
        return (
          <div
            key={`${badge.source}-${badge.field}-${idx}`}
            className={`flex items-start gap-2 px-3 py-1.5 rounded-lg text-xs border ${
              isError
                ? 'bg-red-50 dark:bg-red-950/30 border-red-200 dark:border-red-900/60 text-red-700 dark:text-red-300'
                : isWarning
                  ? 'bg-amber-50 dark:bg-amber-950/30 border-amber-200 dark:border-amber-900/60 text-amber-700 dark:text-amber-300'
                  : 'bg-emerald-50 dark:bg-emerald-950/30 border-emerald-200 dark:border-emerald-900/60 text-emerald-700 dark:text-emerald-300'
            }`}
          >
            {isError ? (
              <XCircle className="w-3.5 h-3.5 mt-0.5 shrink-0" />
            ) : isWarning ? (
              <AlertTriangle className="w-3.5 h-3.5 mt-0.5 shrink-0" />
            ) : (
              <CheckCircle2 className="w-3.5 h-3.5 mt-0.5 shrink-0" />
            )}
            <div className="flex-1 min-w-0">
              <span className="font-mono font-semibold">{badge.field}</span>
              {badge.line !== null && (
                <span className="ml-1.5 px-1.5 py-0.2 rounded bg-black/5 dark:bg-white/10 font-mono text-[10px]">
                  L{badge.line}
                </span>
              )}
              <span className="ml-2">{badge.message}</span>
            </div>
          </div>
        );
      })}
    </div>
  );
}

export function ZkPlayground() {
  const defaultSample = PLAYGROUND_SAMPLES[0];
  const [activeSampleId, setActiveSampleId] = useState<string>(defaultSample.id);
  const [vkJson, setVkJson] = useState<string>(defaultSample.vkJson);
  const [proofJson, setProofJson] = useState<string>(defaultSample.proofJson);
  const [publicJson, setPublicJson] = useState<string>(defaultSample.publicJson);

  const [inputTab, setInputTab] = useState<InputTab>('vk');
  const [outputTab, setOutputTab] = useState<OutputTab>('lib_rs');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const validation = useMemo(
    () => validateSnarkJsBundle(vkJson, proofJson, publicJson),
    [vkJson, proofJson, publicJson]
  );

  const generated = useMemo(() => {
    if (!validation.valid || !validation.vk || !validation.proof || !validation.publicInputs) {
      return null;
    }
    const proofHex = serializeProofHex(validation.proof);
    const libRs = generateLibRs(validation.vk);
    const cargoToml = generateCargoToml();
    const cli = generateStellarCli(proofHex, validation.publicInputs);
    return { proofHex, libRs, cargoToml, cli };
  }, [validation]);

  const loadSample = (sample: PlaygroundSample) => {
    setActiveSampleId(sample.id);
    setVkJson(sample.vkJson);
    setProofJson(sample.proofJson);
    setPublicJson(sample.publicJson);
  };

  const handleCopy = async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(null), 1800);
    } catch {
      // Clipboard API may be unavailable in non-HTTPS contexts
    }
  };

  const handleDownload = (filename: string, content: string) => {
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const badgesBySource = useMemo(() => {
    return {
      vk: validation.badges.filter((b) => b.source === 'vk'),
      proof: validation.badges.filter((b) => b.source === 'proof'),
      public: validation.badges.filter((b) => b.source === 'public'),
    };
  }, [validation.badges]);

  const errorCount = validation.badges.filter((b) => b.severity === 'error').length;

  const activeOutputContent = useMemo(() => {
    if (!generated) return '';
    switch (outputTab) {
      case 'lib_rs':
        return generated.libRs;
      case 'cargo_toml':
        return generated.cargoToml;
      case 'proof_hex':
        return generated.proofHex;
      case 'cli':
        return generated.cli;
    }
  }, [generated, outputTab]);

  const activeOutputFilename = useMemo(() => {
    switch (outputTab) {
      case 'lib_rs':
        return 'lib.rs';
      case 'cargo_toml':
        return 'Cargo.toml';
      case 'proof_hex':
        return 'proof_bytes.hex';
      case 'cli':
        return 'verify.sh';
    }
  }, [outputTab]);

  return (
    <div className="space-y-6">
      {/* 1-Click Sample Circuits */}
      <div className="rounded-2xl border border-neutral-200 dark:border-neutral-800 bg-neutral-50/70 dark:bg-neutral-900/50 p-4">
        <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-neutral-500 dark:text-neutral-400 mb-3">
          <Sparkles className="w-3.5 h-3.5" />
          <span>1-Click Sample Circuits</span>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          {PLAYGROUND_SAMPLES.map((sample) => {
            const isSelected = activeSampleId === sample.id;
            return (
              <button
                key={sample.id}
                type="button"
                onClick={() => loadSample(sample)}
                className={`text-left p-3 rounded-xl border transition-all ${
                  isSelected
                    ? 'border-black dark:border-white bg-white dark:bg-neutral-950 shadow-sm'
                    : 'border-neutral-200 dark:border-neutral-800 bg-white/60 dark:bg-neutral-950/40 hover:border-neutral-400 dark:hover:border-neutral-600'
                }`}
              >
                <div className="flex items-center justify-between gap-2 mb-1">
                  <span className="text-sm font-semibold text-black dark:text-white">
                    {sample.name}
                  </span>
                  <span
                    className={`text-[10px] font-mono px-1.5 py-0.5 rounded border ${
                      sample.id === 'invalid-sample'
                        ? 'bg-red-50 dark:bg-red-950/40 border-red-200 dark:border-red-900 text-red-600 dark:text-red-300'
                        : 'bg-neutral-100 dark:bg-neutral-800 border-neutral-200 dark:border-neutral-700 text-neutral-600 dark:text-neutral-300'
                    }`}
                  >
                    {sample.badge}
                  </span>
                </div>
                <p className="text-xs text-neutral-500 dark:text-neutral-400 line-clamp-2">
                  {sample.description}
                </p>
              </button>
            );
          })}
        </div>
      </div>

      {/* Validation Status Banner */}
      <div
        className={`flex flex-wrap items-center justify-between gap-3 px-4 py-3 rounded-xl border ${
          validation.valid
            ? 'bg-emerald-50/80 dark:bg-emerald-950/30 border-emerald-200 dark:border-emerald-900/60 text-emerald-800 dark:text-emerald-200'
            : 'bg-red-50/80 dark:bg-red-950/30 border-red-200 dark:border-red-900/60 text-red-800 dark:text-red-200'
        }`}
      >
        <div className="flex items-center gap-2.5 text-sm font-medium">
          {validation.valid ? (
            <>
              <CheckCircle2 className="w-5 h-5 text-emerald-600 dark:text-emerald-400 shrink-0" />
              <span>
                BN254 Groth16 bundle validated — G1 curve, G2 Fq2 twist, and Fr scalar bounds passed.
              </span>
            </>
          ) : (
            <>
              <XCircle className="w-5 h-5 text-red-600 dark:text-red-400 shrink-0" />
              <span>
                Validation failed with {errorCount} error{errorCount === 1 ? '' : 's'}. Inspect the
                line-level badges below.
              </span>
            </>
          )}
        </div>
        {generated && (
          <span className="text-xs font-mono px-2 py-1 rounded bg-black/5 dark:bg-white/10">
            256-byte EIP-197 proof ready
          </span>
        )}
      </div>

      {/* Main Two-Column Workspace */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Left: SnarkJS JSON Inputs */}
        <div className="rounded-2xl border border-neutral-200 dark:border-neutral-800 bg-white dark:bg-neutral-950 p-4 flex flex-col">
          <div className="flex items-center justify-between border-b border-neutral-200 dark:border-neutral-800 pb-3 mb-3">
            <h2 className="text-sm font-bold text-black dark:text-white">
              SnarkJS / Circom JSON Inputs
            </h2>
            <div className="flex items-center gap-1">
              {(
                [
                  { id: 'vk', label: 'verification_key.json' },
                  { id: 'proof', label: 'proof.json' },
                  { id: 'public', label: 'public.json' },
                ] as const
              ).map((tab) => {
                const tabErrors = badgesBySource[tab.id].filter(
                  (b) => b.severity === 'error'
                ).length;
                return (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => setInputTab(tab.id)}
                    className={`px-2.5 py-1 rounded-lg text-xs font-mono transition-colors flex items-center gap-1.5 ${
                      inputTab === tab.id
                        ? 'bg-black dark:bg-white text-white dark:text-black font-semibold'
                        : 'text-neutral-600 dark:text-neutral-400 hover:bg-neutral-100 dark:hover:bg-neutral-800'
                    }`}
                  >
                    <span>{tab.label}</span>
                    {tabErrors > 0 && (
                      <span className="w-2 h-2 rounded-full bg-red-500" aria-label="Has errors" />
                    )}
                  </button>
                );
              })}
            </div>
          </div>

          <textarea
            aria-label={`${inputTab} JSON editor`}
            value={
              inputTab === 'vk'
                ? vkJson
                : inputTab === 'proof'
                  ? proofJson
                  : publicJson
            }
            onChange={(e) => {
              setActiveSampleId('custom');
              if (inputTab === 'vk') setVkJson(e.target.value);
              else if (inputTab === 'proof') setProofJson(e.target.value);
              else setPublicJson(e.target.value);
            }}
            spellCheck={false}
            rows={16}
            className="w-full font-mono text-xs leading-relaxed p-3 rounded-xl border border-neutral-200 dark:border-neutral-800 bg-neutral-50 dark:bg-neutral-900 text-neutral-900 dark:text-neutral-100 focus:outline-none focus:ring-2 focus:ring-black dark:focus:ring-white resize-y"
          />

          <BadgeList badges={badgesBySource[inputTab]} />
        </div>

        {/* Right: Generated Soroban Artifacts */}
        <div className="rounded-2xl border border-neutral-200 dark:border-neutral-800 bg-white dark:bg-neutral-950 p-4 flex flex-col">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-neutral-200 dark:border-neutral-800 pb-3 mb-3">
            <div className="flex items-center gap-1">
              {(
                [
                  { id: 'lib_rs', label: 'lib.rs', icon: FileCode2 },
                  { id: 'cargo_toml', label: 'Cargo.toml', icon: FileCode2 },
                  { id: 'proof_hex', label: 'proof_bytes', icon: Binary },
                  { id: 'cli', label: 'Stellar CLI', icon: Terminal },
                ] as const
              ).map((tab) => {
                const Icon = tab.icon;
                return (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => setOutputTab(tab.id)}
                    className={`px-2.5 py-1 rounded-lg text-xs font-mono transition-colors flex items-center gap-1.5 ${
                      outputTab === tab.id
                        ? 'bg-black dark:bg-white text-white dark:text-black font-semibold'
                        : 'text-neutral-600 dark:text-neutral-400 hover:bg-neutral-100 dark:hover:bg-neutral-800'
                    }`}
                  >
                    <Icon className="w-3.5 h-3.5" />
                    <span>{tab.label}</span>
                  </button>
                );
              })}
            </div>

            {generated && (
              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  onClick={() => handleCopy(outputTab, activeOutputContent)}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-xs font-medium border border-neutral-200 dark:border-neutral-800 hover:bg-neutral-100 dark:hover:bg-neutral-800 transition-colors"
                >
                  {copiedKey === outputTab ? (
                    <>
                      <Check className="w-3.5 h-3.5 text-emerald-500" />
                      <span>Copied</span>
                    </>
                  ) : (
                    <>
                      <Copy className="w-3.5 h-3.5" />
                      <span>Copy</span>
                    </>
                  )}
                </button>
                <button
                  type="button"
                  onClick={() => handleDownload(activeOutputFilename, activeOutputContent)}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-xs font-medium border border-neutral-200 dark:border-neutral-800 hover:bg-neutral-100 dark:hover:bg-neutral-800 transition-colors"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Download</span>
                </button>
              </div>
            )}
          </div>

          {generated ? (
            <pre className="flex-1 overflow-auto font-mono text-xs leading-relaxed p-3 rounded-xl border border-neutral-200 dark:border-neutral-800 bg-neutral-50 dark:bg-neutral-900 text-neutral-900 dark:text-neutral-100 whitespace-pre-wrap break-all max-h-[460px]">
              <code>{activeOutputContent}</code>
            </pre>
          ) : (
            <div className="flex-1 flex flex-col items-center justify-center text-center p-8 rounded-xl border border-dashed border-neutral-300 dark:border-neutral-800 text-neutral-500 dark:text-neutral-400">
              <XCircle className="w-8 h-8 mb-2 text-red-500/70" />
              <p className="text-sm font-medium text-neutral-700 dark:text-neutral-300">
                Fix BN254 validation errors to generate Soroban code
              </p>
              <p className="text-xs mt-1 max-w-sm">
                All G1 points, G2 twist points, and Fr public inputs must pass curve and field
                checks before emitting deployable Rust code.
              </p>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
