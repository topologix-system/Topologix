import type { AxiosResponse } from 'axios'
import { afterEach, describe, expect, it, vi } from 'vitest'

import { makeFileWithPath } from '../__tests__/folderEntries'

describe('api snapshot file upload', () => {
  afterEach(() => {
    vi.restoreAllMocks()
    delete window.__TOPOLOGIX_CONFIG__
  })

  it('names the multipart file part by the file name, not by the relative path of a file chosen from a folder', async () => {
    vi.resetModules()
    window.__TOPOLOGIX_CONFIG__ = { authEnabled: false, apiBaseUrl: '' }
    const { apiClient, snapshotAPI } = await import('./api')
    const stored = { name: 'r2.conf', size_bytes: 12, modified_at: '2026-01-01T00:00:00Z', requires_reinitialize: false }
    const post = vi.spyOn(apiClient, 'post').mockResolvedValue({ data: { data: stored } } as AxiosResponse)
    const append = vi.spyOn(FormData.prototype, 'append')
    const file = makeFileWithPath('r2.conf', 'configs/site-a/r2.conf')

    await expect(snapshotAPI.uploadFile('snap-a', file)).resolves.toEqual(stored)

    expect(file.webkitRelativePath).toBe('configs/site-a/r2.conf')
    expect(append).toHaveBeenCalledTimes(1)
    expect(append).toHaveBeenCalledWith('file', file, 'r2.conf')
    expect(post).toHaveBeenCalledTimes(1)
    expect(post).toHaveBeenCalledWith('/snapshots/snap-a/files', expect.any(FormData), {
      headers: { 'Content-Type': 'multipart/form-data' },
    })
  })
})
