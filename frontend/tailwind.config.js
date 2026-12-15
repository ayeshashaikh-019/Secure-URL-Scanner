/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,jsx}'],
  theme: { extend: {
    colors: {
      ink: '#17231f', forest: '#174a3a', mint: '#dff5e9', lime: '#a7e7b9',
      paper: '#f6f8f5', muted: '#66736c', line: '#e4eae5'
    },
    boxShadow: { soft: '0 16px 50px rgba(20, 48, 36, .08)' }
  } },
  plugins: [],
}
