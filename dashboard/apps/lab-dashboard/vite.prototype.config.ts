import { resolve } from 'node:path'
import { defineConfig, mergeConfig } from 'vite'
import { dashboardConfig } from '../../packages/app-kit/vite-config'

const appDir = import.meta.dirname

export default defineConfig(({ mode }) => mergeConfig(dashboardConfig(appDir, mode, 5175), {
  root: resolve(appDir, 'prototype'),
  build: {
    outDir: resolve(appDir, 'dist-prototype'),
    emptyOutDir: true,
    rollupOptions: {
      input: resolve(appDir, 'prototype/index.html'),
    },
  },
  resolve: {
    alias: [
      { find: /^\/src\/(.*)$/, replacement: `${resolve(appDir, 'src')}/$1` },
    ],
  },
}))
