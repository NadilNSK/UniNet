/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,jsx}'],
  theme: {
    extend: {
      colors: {
        noc: {
          bg: '#080B10',
          dark: '#111820',
          card: '#19232D',
          green: '#00FF88',
          blue: '#00BFFF',
          red: '#FF3344',
          white: '#F1F5F9',
          muted: '#8493A3',
        },
      },
      fontFamily: {
        sans: ['Inter', 'system-ui', '-apple-system', 'sans-serif'],
        display: ['Rajdhani', 'Inter', 'sans-serif'],
        mono: ['"JetBrains Mono"', 'ui-monospace', 'SFMono-Regular', 'monospace'],
      },
      boxShadow: {
        'glow-green': '0 0 16px rgba(0, 255, 136, 0.18)',
        'glow-blue': '0 0 16px rgba(0, 191, 255, 0.18)',
        'glow-red': '0 0 16px rgba(255, 51, 68, 0.22)',
      },
    },
  },
  plugins: [],
};
