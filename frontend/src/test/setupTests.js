import '@testing-library/jest-dom';

class ResizeObserverMock {
  constructor(callback) {
    this.callback = callback;
  }
  observe(target) {
    if (this.callback) {
      this.callback([
        {
          target,
          contentRect: { width: 640, height: 224, top: 0, left: 0, bottom: 224, right: 640 },
        },
      ]);
    }
  }
  unobserve() {}
  disconnect() {}
}

globalThis.ResizeObserver = ResizeObserverMock;

Object.defineProperty(HTMLElement.prototype, 'offsetWidth', {
  configurable: true,
  value: 640,
});

Object.defineProperty(HTMLElement.prototype, 'offsetHeight', {
  configurable: true,
  value: 224,
});

