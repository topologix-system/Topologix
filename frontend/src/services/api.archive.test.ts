import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios'
import { afterEach, describe, expect, it, vi } from 'vitest'

const archive = new Blob(['zip bytes'], { type: 'application/zip' })

async function loadClient(authEnabled: boolean) {
  vi.resetModules()
  window.__TOPOLOGIX_CONFIG__ = { authEnabled, apiBaseUrl: '' }
  if (authEnabled) {
    localStorage.setItem('user', JSON.stringify({ username: 'alice', roles: ['viewer'], email: 'alice@example.test' }))
    localStorage.setItem('token_expires_at', String(Date.now() + 3600 * 1000))
  }
  const requests: InternalAxiosRequestConfig[] = []
  const { default: axios } = await import('axios')
  axios.defaults.adapter = (config) => {
    requests.push(config)
    const response: AxiosResponse = {
      data: archive,
      status: 200,
      statusText: 'OK',
      headers: { 'content-type': 'application/zip' },
      config,
    }
    return Promise.resolve(response)
  }
  return { client: await import('./api'), requests }
}

describe.each([false, true])('api (auth=%s) snapshot ZIP download', (authEnabled) => {
  afterEach(() => {
    delete window.__TOPOLOGIX_CONFIG__
    localStorage.clear()
    sessionStorage.clear()
  })

  it('requests the archive route as a blob without a client timeout and returns the blob', async () => {
    const { client, requests } = await loadClient(authEnabled)

    const result = await client.snapshotAPI.downloadArchive('snap-a')

    expect(result).toBe(archive)
    expect(requests).toHaveLength(1)
    const [config] = requests
    expect(config.method).toBe('get')
    expect(config.url?.replace(/^.*\/api/, '')).toBe('/snapshots/snap-a/archive')
    expect(config.responseType).toBe('blob')
    expect(config.timeout).toBe(0)
    expect(config.data).toBeUndefined()
    expect(config.headers?.get?.('X-CSRF-Token') ?? undefined).toBeUndefined()
  })
})
