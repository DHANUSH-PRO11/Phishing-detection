import '@testing-library/jest-dom';
import { vi } from 'vitest';

global.ResizeObserver = class ResizeObserver {
  observe() {}
  unobserve() {}
  disconnect() {}
};

if (typeof window !== 'undefined') {
  window.scrollTo = vi.fn();
}

const originalWarn = console.warn;
const originalError = console.error;
console.warn = (...args) => {
  if (typeof args[0] === 'string' && args[0].includes('The width(0) and height(0) of chart')) return;
  originalWarn(...args);
};
console.error = (...args) => {
  if (typeof args[0] === 'string' && args[0].includes('The width(0) and height(0) of chart')) return;
  originalError(...args);
};
