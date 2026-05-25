// components/ModelSettings.tsx

import React, { useState, useEffect } from 'react';
import { X, Cpu, Globe, Key, Settings, Sparkles } from 'lucide-react';
import { ProviderType, getModelConfig, setModelConfig } from '../services/modelProvider';

interface ModelSettingsProps {
  onClose: () => void;
}

const ModelSettings: React.FC<ModelSettingsProps> = ({ onClose }) => {
  const [provider, setProvider] = useState<ProviderType>(ProviderType.GEMINI);
  const [model, setModel] = useState('gemini-2.5-flash');
  const [baseUrl, setBaseUrl] = useState('');
  const [apiKey, setApiKey] = useState('');

  // Load existing config on mount
  useEffect(() => {
    const cfg = getModelConfig();
    setProvider(cfg.provider);
    setModel(cfg.model);
    setBaseUrl(cfg.baseUrl ?? '');
    setApiKey(cfg.apiKey ?? '');
  }, []);

  const handleProviderPreset = (type: ProviderType) => {
    setProvider(type);
    if (type === ProviderType.GEMINI) {
      setModel('gemini-2.5-flash');
      setBaseUrl('');
    } else if (type === ProviderType.OPENAI) {
      setModel('gpt-4o-mini');
      setBaseUrl('https://api.openai.com');
    } else if (type === ProviderType.OLLAMA) {
      setModel('llama3');
      setBaseUrl('http://localhost:11434');
    }
  };

  const handleLMStudioPreset = () => {
    setProvider(ProviderType.OPENAI);
    setModel('qwen2.5-coder-7b-instruct');
    setBaseUrl('http://localhost:1234');
    setApiKey('lm-studio');
  };

  const handleSave = () => {
    const newConfig = {
      provider,
      model: model.trim(),
      baseUrl: baseUrl.trim() || undefined,
      apiKey: apiKey.trim() || undefined,
    };
    setModelConfig(newConfig);
    onClose();
  };

  const handleReset = () => {
    if (window.confirm("Are you sure you want to delete all saved API keys and configurations?")) {
      localStorage.removeItem('modelConfig');
      onClose();
    }
  };

  return (
    <div className="fixed inset-0 bg-black/60 backdrop-blur-sm flex items-center justify-center z-50 p-4 transition-opacity animate-fade-in">
      <div className="bg-surface-card border border-hairline rounded-2xl shadow-xl w-full max-w-md overflow-hidden transform scale-95 transition-transform duration-300 animate-slide-up">
        {/* Modal Header */}
        <div className="px-6 py-5 border-b border-hairline flex items-center justify-between bg-canvas-soft">
          <div className="flex items-center gap-2">
            <div className="bg-primary/10 text-primary p-2 rounded-lg">
              <Settings size={20} />
            </div>
            <div>
              <h3 className="font-semibold text-lg text-ink tracking-tight">AI Provider Settings</h3>
              <p className="text-xs text-muted">Configure your dynamic AI execution engine</p>
            </div>
          </div>
          <button 
            onClick={onClose} 
            className="text-muted hover:text-ink transition-colors p-1.5 hover:bg-canvas-soft rounded-lg"
          >
            <X size={18} />
          </button>
        </div>

        {/* Modal Body */}
        <div className="p-6 space-y-5">
          {/* Quick presets row */}
          <div>
            <span className="block text-xs font-semibold uppercase tracking-wider text-muted mb-2.5">
              Quick Provider Presets
            </span>
            <div className="grid grid-cols-2 gap-2">
              <button
                type="button"
                onClick={() => handleProviderPreset(ProviderType.GEMINI)}
                className={`py-2 px-3 rounded-lg text-xs font-medium border flex items-center gap-1.5 transition-all justify-center ${provider === ProviderType.GEMINI ? 'bg-ink text-canvas border-ink' : 'bg-canvas-soft border-hairline hover:bg-canvas text-body'}`}
              >
                <Sparkles size={14} /> Gemini Cloud
              </button>
              <button
                type="button"
                onClick={() => handleProviderPreset(ProviderType.OPENAI)}
                className={`py-2 px-3 rounded-lg text-xs font-medium border flex items-center gap-1.5 transition-all justify-center ${provider === ProviderType.OPENAI && baseUrl.includes('openai.com') ? 'bg-ink text-canvas border-ink' : 'bg-canvas-soft border-hairline hover:bg-canvas text-body'}`}
              >
                <Sparkles size={14} /> OpenAI Cloud
              </button>
              <button
                type="button"
                onClick={() => handleProviderPreset(ProviderType.OLLAMA)}
                className={`py-2 px-3 rounded-lg text-xs font-medium border flex items-center gap-1.5 transition-all justify-center ${provider === ProviderType.OLLAMA ? 'bg-ink text-canvas border-ink' : 'bg-canvas-soft border-hairline hover:bg-canvas text-body'}`}
              >
                <Cpu size={14} /> Ollama (Local)
              </button>
              <button
                type="button"
                onClick={handleLMStudioPreset}
                className={`py-2 px-3 rounded-lg text-xs font-medium border flex items-center gap-1.5 transition-all justify-center ${provider === ProviderType.OPENAI && baseUrl.includes('1234') ? 'bg-ink text-canvas border-ink' : 'bg-canvas-soft border-hairline hover:bg-canvas text-body'}`}
              >
                <Cpu size={14} /> LM Studio (Local)
              </button>
            </div>
          </div>

          <div className="h-[1px] bg-hairline-soft" />

          {/* Provider Select */}
          <div className="space-y-1.5">
            <label className="block text-xs font-semibold uppercase tracking-wider text-muted">
              AI Provider Type
            </label>
            <select
              value={provider}
              onChange={(e) => handleProviderPreset(e.target.value as ProviderType)}
              className="w-full bg-canvas border border-hairline text-ink rounded-lg px-3 py-2.5 text-sm focus:outline-none focus:border-hairline-strong transition-colors"
            >
              <option value={ProviderType.GEMINI}>Google Gemini (Cloud)</option>
              <option value={ProviderType.OPENAI}>OpenAI-compatible Endpoint (Cloud/Local)</option>
              <option value={ProviderType.OLLAMA}>Ollama (Local)</option>
            </select>
          </div>

          {/* Model Name */}
          <div className="space-y-1.5">
            <label className="block text-xs font-semibold uppercase tracking-wider text-muted flex items-center gap-1">
              <Cpu size={12} /> Model ID / Identifier
            </label>
            <input
              type="text"
              placeholder={provider === ProviderType.GEMINI ? 'gemini-2.5-flash' : 'e.g. gpt-4o-mini, llama3, qwen2.5'}
              value={model}
              onChange={(e) => setModel(e.target.value)}
              className="w-full bg-canvas border border-hairline text-ink rounded-lg px-3 py-2.5 text-sm focus:outline-none focus:border-hairline-strong transition-colors"
            />
          </div>

          {/* Base URL (for customizable models) */}
          {provider !== ProviderType.GEMINI && (
            <div className="space-y-1.5">
              <label className="block text-xs font-semibold uppercase tracking-wider text-muted flex items-center gap-1">
                <Globe size={12} /> Base URL Endpoint
              </label>
              <input
                type="text"
                placeholder={provider === ProviderType.OLLAMA ? 'http://localhost:11434' : 'http://localhost:1234 or https://api.openai.com'}
                value={baseUrl}
                onChange={(e) => setBaseUrl(e.target.value)}
                className="w-full bg-canvas border border-hairline text-ink rounded-lg px-3 py-2.5 text-sm focus:outline-none focus:border-hairline-strong transition-colors"
              />
            </div>
          )}

          {/* API Key */}
          <div className="space-y-1.5">
            <label className="block text-xs font-semibold uppercase tracking-wider text-muted flex items-center gap-1">
              <Key size={12} /> API Key
            </label>
            <input
              type="password"
              placeholder={provider === ProviderType.GEMINI ? 'Enter Gemini API Key' : 'Enter API Key (Optional for Local)'}
              value={apiKey}
              onChange={(e) => setApiKey(e.target.value)}
              className="w-full bg-canvas border border-hairline text-ink rounded-lg px-3 py-2.5 text-sm focus:outline-none focus:border-hairline-strong transition-colors"
            />
          </div>
        </div>

        {/* Modal Footer */}
        <div className="px-6 py-4 bg-canvas-soft border-t border-hairline flex items-center justify-between">
          <button
            type="button"
            onClick={handleReset}
            className="px-4 py-2 text-sm font-medium text-semantic-error hover:bg-semantic-error/10 border border-transparent hover:border-semantic-error/30 rounded-lg transition-colors"
          >
            Reset Total
          </button>
          
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={onClose}
              className="px-4 py-2 text-sm font-medium hover:bg-canvas-soft border border-transparent rounded-lg text-body transition-colors"
            >
              Cancel
            </button>
            <button
              type="button"
              onClick={handleSave}
              className="px-5 py-2 text-sm font-medium bg-primary hover:bg-primary-active text-on-primary rounded-lg transition-colors shadow-sm"
            >
              Save Configuration
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};

export default ModelSettings;
