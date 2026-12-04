'use client';

import React from 'react';

export const DashboardSkeleton: React.FC = () => {
  return (
    <div className="space-y-6 animate-pulse" aria-label="Loading capture analysis">
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {[0, 1, 2, 3].map((i) => (
          <div
            key={i}
            className="h-28 rounded-xl border border-line bg-surface p-4 space-y-3"
          >
            <div className="h-3 w-24 rounded bg-surface-raised" />
            <div className="h-7 w-28 rounded bg-surface-raised" />
            <div className="h-2.5 w-36 rounded bg-surface-raised" />
          </div>
        ))}
      </div>

      <div className="h-36 rounded-xl border border-line bg-surface p-5 space-y-3">
        <div className="h-3.5 w-48 rounded bg-surface-raised" />
        <div className="h-20 w-full rounded-lg bg-surface-raised" />
      </div>

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-3">
        {[0, 1, 2].map((i) => (
          <div
            key={i}
            className="h-72 rounded-xl border border-line bg-surface p-5 space-y-3"
          >
            <div className="h-4 w-32 rounded bg-surface-raised" />
            <div className="h-10 w-full rounded bg-surface-raised" />
            <div className="h-10 w-full rounded bg-surface-raised" />
            <div className="h-10 w-full rounded bg-surface-raised" />
          </div>
        ))}
      </div>
    </div>
  );
};
