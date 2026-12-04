'use client';

import React, { useEffect } from 'react';

interface DialogShellProps {
  isOpen: boolean;
  onClose: () => void;
  titleId: string;
  variant?: 'modal' | 'drawer';
  maxWidthClass?: string;
  children: React.ReactNode;
}

export const DialogShell: React.FC<DialogShellProps> = ({
  isOpen,
  onClose,
  titleId,
  variant = 'modal',
  maxWidthClass = 'max-w-2xl',
  children,
}) => {
  useEffect(() => {
    if (!isOpen) return;

    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.stopPropagation();
        onClose();
      }
    };

    window.addEventListener('keydown', onKeyDown);
    return () => {
      document.body.style.overflow = prevOverflow;
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [isOpen, onClose]);

  if (!isOpen) return null;

  if (variant === 'drawer') {
    return (
      <div
        className="fixed inset-0 z-50 flex justify-end bg-black/60"
        onMouseDown={(e) => {
          if (e.target === e.currentTarget) onClose();
        }}
      >
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby={titleId}
          className="relative flex h-full w-full max-w-md flex-col border-l border-line bg-surface shadow-2xl"
        >
          {children}
        </div>
      </div>
    );
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/65 p-4"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        className={`w-full ${maxWidthClass} max-h-[90vh] flex flex-col overflow-hidden rounded-2xl border border-line bg-surface shadow-2xl`}
      >
        {children}
      </div>
    </div>
  );
};
