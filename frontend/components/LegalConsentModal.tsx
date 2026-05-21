import React from 'react';
import { ShieldCheck } from 'lucide-react';

interface LegalConsentModalProps {
  consent: boolean;
  onConsentChange: (value: boolean) => void;
  onAccept: () => void;
  onOpenEula: () => void;
}

const LegalConsentModal: React.FC<LegalConsentModalProps> = ({
  consent,
  onConsentChange,
  onAccept,
  onOpenEula,
}) => {
  return (
    <div className="fixed inset-0 bg-black/60 backdrop-blur-sm flex items-center justify-center z-50 p-4">
      <div className="bg-surface-card border border-hairline rounded-2xl shadow-xl w-full max-w-lg overflow-hidden">
        <div className="px-6 py-5 border-b border-hairline bg-canvas-soft">
          <div className="flex items-center gap-3">
            <div className="bg-primary/10 text-primary p-2 rounded-lg">
              <ShieldCheck size={22} />
            </div>
            <div>
              <h3 className="font-semibold text-lg text-ink tracking-tight">Legal Authorization Required</h3>
              <p className="text-xs text-muted">Confirm permission before starting any scan</p>
            </div>
          </div>
        </div>

        <div className="p-6 space-y-5 text-left">
          <p className="text-sm text-body leading-relaxed">
            Breach Finder is intended only for defensive, educational, and authorized testing. Unauthorized scanning may violate laws, contracts, provider terms, or acceptable-use policies.
          </p>

          <div className="rounded-lg border border-hairline bg-canvas-soft p-4">
            <label className="flex items-start gap-3 text-sm text-ink cursor-pointer">
              <input
                type="checkbox"
                checked={consent}
                onChange={(event) => onConsentChange(event.target.checked)}
                className="mt-1 h-4 w-4 accent-primary"
              />
              <span>saya setuju bahwa saya memiliki izin tertulis untuk memindai url ini</span>
            </label>
          </div>

          <button
            type="button"
            onClick={onOpenEula}
            className="text-sm font-medium text-primary hover:text-primary-active transition-colors"
          >
            baca eula selengkapnya
          </button>
        </div>

        <div className="px-6 py-4 bg-canvas-soft border-t border-hairline flex items-center justify-end">
          <button
            type="button"
            onClick={onAccept}
            disabled={!consent}
            className="px-5 py-2 text-sm font-medium bg-primary hover:bg-primary-active text-on-primary rounded-lg transition-colors shadow-sm disabled:opacity-50 disabled:cursor-not-allowed"
          >
            I Understand
          </button>
        </div>
      </div>
    </div>
  );
};

export default LegalConsentModal;
