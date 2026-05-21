import React from 'react';
import { FileText, X } from 'lucide-react';

interface EulaModalProps {
  onClose: () => void;
}

const EulaModal: React.FC<EulaModalProps> = ({ onClose }) => {
  return (
    <div className="fixed inset-0 bg-black/70 backdrop-blur-sm flex items-center justify-center z-[60] p-4">
      <div className="bg-surface-card border border-hairline rounded-2xl shadow-xl w-full max-w-2xl max-h-[86vh] overflow-hidden">
        <div className="px-6 py-5 border-b border-hairline flex items-center justify-between bg-canvas-soft">
          <div className="flex items-center gap-2">
            <div className="bg-primary/10 text-primary p-2 rounded-lg">
              <FileText size={20} />
            </div>
            <div>
              <h3 className="font-semibold text-lg text-ink tracking-tight">End User License Agreement</h3>
              <p className="text-xs text-muted">Terms for authorized use of Breach Finder</p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="text-muted hover:text-ink transition-colors p-1.5 hover:bg-canvas-soft rounded-lg"
            aria-label="Close EULA"
          >
            <X size={18} />
          </button>
        </div>

        <div className="p-6 space-y-5 overflow-y-auto max-h-[64vh] text-left">
          <section className="space-y-2">
            <h4 className="text-sm font-semibold uppercase tracking-wider text-muted">Authorized Use Only</h4>
            <p className="text-sm text-body leading-relaxed">
              Breach Finder is licensed for educational, defensive, and explicitly authorized security testing. You may only scan systems that you own, administer, or have written permission to test.
            </p>
          </section>

          <section className="space-y-2">
            <h4 className="text-sm font-semibold uppercase tracking-wider text-muted">Revocation for Malicious Activity</h4>
            <p className="text-sm text-body leading-relaxed">
              Any right to use this tool is immediately revoked, void, and terminated if the software is used for illegal cyber activity, malicious activity, unauthorized reconnaissance, credential theft, exploitation, data theft, service disruption, harassment, denial-of-service activity, or any action that violates applicable law, contracts, acceptable-use policies, or terms of service.
            </p>
          </section>

          <section className="space-y-2">
            <h4 className="text-sm font-semibold uppercase tracking-wider text-muted">User Responsibility</h4>
            <p className="text-sm text-body leading-relaxed">
              You are solely responsible for confirming that each target is within scope and that your testing is legal, authorized, and proportionate. AI-generated reports are informational and must not be represented as certified audit results without independent professional verification.
            </p>
          </section>

          <section className="space-y-2">
            <h4 className="text-sm font-semibold uppercase tracking-wider text-muted">No Warranty</h4>
            <p className="text-sm text-body leading-relaxed">
              The software is provided as is, without warranty. The author and contributors disclaim liability for misuse, unauthorized activity, damages, service disruption, legal claims, or consequences caused by use of this tool.
            </p>
          </section>
        </div>

        <div className="px-6 py-4 bg-canvas-soft border-t border-hairline flex items-center justify-end">
          <button
            type="button"
            onClick={onClose}
            className="px-5 py-2 text-sm font-medium bg-primary hover:bg-primary-active text-on-primary rounded-lg transition-colors shadow-sm"
          >
            Close EULA
          </button>
        </div>
      </div>
    </div>
  );
};

export default EulaModal;
