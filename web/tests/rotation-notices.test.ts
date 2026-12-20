import { afterEach, beforeEach, expect, mock, spyOn, test } from 'bun:test'
import { createPinia, setActivePinia } from 'pinia'
import { accountsApi } from '../src/api/accounts.ts'
import { useAccountsStore } from '../src/stores/accounts.ts'
import { useSystemStore } from '../src/stores/system.ts'
import { useToastStore } from '../src/stores/toast.ts'

beforeEach(() => {
  setActivePinia(createPinia())
  spyOn(accountsApi, 'list').mockResolvedValue([])
  spyOn(accountsApi, 'getActive').mockResolvedValue({
    id: 'test',
    name: 'Test',
    email: null,
    created_at: '2026-01-01',
    auth_user: '0',
    enabled: true,
    group: '',
  })
  spyOn(useSystemStore(), 'fetchRotation').mockResolvedValue(undefined)
})

afterEach(() => mock.restore())

const base = { ok: true, status: 200, account_id: 'test', updated: [] as string[] }
const cases = [
  [base, 'warning', '无法确认续期'],
  [{ ...base, updated: ['test'] }, 'info', '尚未验证登录状态'],
  [{ ...base, skipped: 'recent_rotation_reused' }, 'info', '未发起轮换'],
  [{ ...base, ok: false, outcome: 'stale' }, 'info', '已忽略'],
  [{ ...base, ok: false, status: 429, error: 'PRIVATE' }, 'error', '429'],
] as const

for (const [response, type, phrase] of cases) {
  test(phrase, async () => {
    spyOn(accountsApi, 'rotateCookies').mockResolvedValue(response)
    await useAccountsStore().rotateAccountCookies('test')
    const [notice] = useToastStore().toasts
    expect(notice.type).toBe(type)
    expect(notice.message).toContain(phrase)
    expect(notice.message).not.toMatch(/探活正常|续期完成|PRIVATE/)
  })
}
