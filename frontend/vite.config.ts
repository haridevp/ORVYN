import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// Default to loopback for host dev, but the containerized frontend runs on its
// own network namespace where 127.0.0.1 is the container itself - set
// BACKEND_URL=http://fastapi_app:8000 there to reach the backend service.
const backendUrl = process.env.BACKEND_URL || 'http://127.0.0.1:8000'

// base: './' ensures relative asset paths work anywhere (GitHub Pages repo subpaths,
// custom domains, and local preview servers) without 404s.
export default defineConfig({
  base: './',
  plugins: [react()],
  server: {
    proxy: {
      '/scan': backendUrl,
      '/scans': backendUrl,
      '/health': backendUrl,
      '/environment': backendUrl,
      '/target': backendUrl,
      '/mcp': backendUrl,
      '/templates': backendUrl,
      '/reports': backendUrl,
      '/architecture': backendUrl,
    }
  }
})
