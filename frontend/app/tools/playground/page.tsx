import React from 'react';
import { DocsLayout } from '../../../components/DocsLayout';
import { ZkPlayground } from '../../../components/playground/ZkPlayground';

export default function PlaygroundPage() {
  return (
    <DocsLayout>
      <div className="min-h-screen text-black dark:text-white p-2">
        <div className="max-w-6xl mx-auto space-y-8">
          <div className="space-y-3">
            <div className="inline-flex items-center px-2.5 py-1 rounded-full text-xs font-mono font-semibold bg-neutral-100 dark:bg-neutral-800 text-neutral-700 dark:text-neutral-300 border border-neutral-200 dark:border-neutral-700">
              Zero-Install Browser Tool
            </div>
            <h1 className="text-4xl font-bold tracking-tight">Soroban ZK Playground</h1>
            <p className="text-zinc-600 dark:text-zinc-400 text-lg max-w-3xl">
              Paste your SnarkJS / Circom <code className="font-mono text-sm">verification_key.json</code>,{' '}
              <code className="font-mono text-sm">proof.json</code>, and{' '}
              <code className="font-mono text-sm">public.json</code> to validate BN254 curve points
              client-side and immediately generate deployable{' '}
              <code className="font-mono text-sm">#![no_std]</code> Soroban Rust contracts and
              Testnet CLI commands.
            </p>
          </div>

          <ZkPlayground />
        </div>
      </div>
    </DocsLayout>
  );
}
