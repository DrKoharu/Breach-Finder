import React from 'react';
import { ScanStage } from '../types';

interface TimelinePillProps {
  stage: ScanStage;
  activeStage: ScanStage;
}

export const TimelinePill: React.FC<TimelinePillProps> = ({ stage, activeStage }) => {
  const isActive = stage === activeStage;
  
  let bgColor = 'bg-surface-strong';
  let textColor = 'text-ink';
  let label = stage.toUpperCase();

  if (isActive || activeStage === 'done') {
    switch (stage) {
      case 'thinking':
        bgColor = 'bg-timeline-thinking';
        break;
      case 'grepping':
        bgColor = 'bg-timeline-grep';
        break;
      case 'reading':
        bgColor = 'bg-timeline-read';
        break;
      case 'editing':
        bgColor = 'bg-timeline-edit';
        break;
      case 'done':
        bgColor = 'bg-timeline-done';
        textColor = 'text-on-primary';
        break;
    }
  }

  // If it's a past stage, keep it colored but maybe slightly muted? 
  // Design system says these are for active stages. Let's just color them if they are active or done.
  const isPast = ['thinking', 'grepping', 'reading', 'editing', 'done'].indexOf(stage) < ['thinking', 'grepping', 'reading', 'editing', 'done'].indexOf(activeStage);
  
  if (isPast && activeStage !== 'done') {
     switch (stage) {
      case 'thinking': bgColor = 'bg-timeline-thinking opacity-50'; break;
      case 'grepping': bgColor = 'bg-timeline-grep opacity-50'; break;
      case 'reading': bgColor = 'bg-timeline-read opacity-50'; break;
      case 'editing': bgColor = 'bg-timeline-edit opacity-50'; break;
    }
  }

  return (
    <div className={`px-2.5 py-1 rounded-full text-[11px] font-semibold tracking-[0.88px] uppercase transition-colors duration-300 ${bgColor} ${textColor}`}>
      {label}
    </div>
  );
};
