/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        paper: {
          sidebar: '#EFECE7',
          canvas: '#FAF9F7',
          subtle: '#F4F3F1',
          border: '#E5E1DA',
          ink: '#1C1B19',
          muted: '#6E6A63',
          soft: '#8C877E',
        },
        sage: {
          DEFAULT: '#2F614E',
          bg: '#EBF2EE',
          border: '#CFE0D6',
        },
        amberink: {
          DEFAULT: '#8F5A16',
          bg: '#FBF3E4',
          border: '#E8D2A9',
        },
        brick: {
          DEFAULT: '#8F322B',
          bg: '#F9ECEA',
          border: '#E4C5C1',
        },
      },
      fontFamily: {
        mono: ['"Cascadia Mono"', '"JetBrains Mono"', 'ui-monospace', 'SFMono-Regular', 'Menlo', 'Consolas', 'monospace'],
      },
    },
  },
  plugins: [],
};
