import './style.css'
import { formatUnits } from 'viem'
import { createHistory, type HistoryEntry, type HistoryQuery } from './history.ts'
import { createNetworks } from './networks.ts'
import { createPayments, type ApprovedWalletAction } from './payments.ts'
import { createWallet, getWalletMessage, type EthereumProvider, type WalletState } from './wallet.ts'

type InjectedProvider = EthereumProvider & { isMetaMask?: boolean; providers?: InjectedProvider[] }
type AnnouncedProvider = { info?: { rdns?: string }; provider?: InjectedProvider }
type Tracking = { chainId: number; hash: string }

type WalletConnection = {
  account: string; chainId: number; balanceWei: string | null; balanceObservedMs: number;
}

type WalletComponent = {
  parentElement: ShadowRoot
  data?: {
    approvedTransfer?: ApprovedWalletAction | null
    connection?: WalletConnection | null
    submittedHash?: string | null
  }
  setStateValue: (name: string, value: unknown) => void
  setTriggerValue: (name: string, value: unknown) => void
}

type MountedWallet = {
  update: (component: WalletComponent) => void
  dispose: () => void
}

type WalletMount = HTMLDivElement & { icebergWallet?: MountedWallet }

let walletActionPending = false

export default function renderWalletComponent(component: WalletComponent) {
  const { parentElement } = component
  const slot = parentElement.querySelector<WalletMount>('#wallet-mount')
  const template = parentElement.querySelector<HTMLTemplateElement>('#wallet-template')
  if (!slot || !template) throw new Error('The wallet controls are unavailable.')
  const mounted = slot.icebergWallet ??= mountWallet(slot, template, component)
  mounted.update(component)

  return () => {
    // Streamlit can call the renderer again while its HTML is still mounted.
    queueMicrotask(() => {
      if (!slot.isConnected && slot.icebergWallet === mounted) {
        mounted.dispose()
        delete slot.icebergWallet
      }
    })
  }
}

function mountWallet(slot: WalletMount, template: HTMLTemplateElement, component: WalletComponent): MountedWallet {
  const view = document.createElement('div')
  view.className = 'wallet-panel'
  view.append(template.content.cloneNode(true))
  slot.replaceChildren(view)
  const events = new AbortController()
  let disposed = false
  let latest = component
  let lastReportedConnection = connectionKey(component.data?.connection)

  function element<ElementType extends HTMLElement>(id: string): ElementType {
    return view.querySelector("#" + id) as ElementType
  }

  const networks = createNetworks(import.meta.env.VITE_LOCAL_TOKEN_ADDRESS)
  const connectButton = element<HTMLButtonElement>('connect-wallet')
  const sendForm = element<HTMLFormElement>('send-form')
  const assetField = element<HTMLSelectElement>('send-asset')
  const recipientField = element<HTMLInputElement>('send-recipient')
  const amountField = element<HTMLInputElement>('send-amount')
  const prepareButton = element<HTMLButtonElement>('prepare-payment')
  const copyButton = element<HTMLButtonElement>('copy-address')
  const statusNetwork = element<HTMLSelectElement>('status-network')
  const statusHash = element<HTMLInputElement>('status-hash')
  const transactionDialog = element<HTMLDialogElement>('transaction-dialog')
  const historyStart = element<HTMLInputElement>('history-start')
  const historyEnd = element<HTMLInputElement>('history-end')
  const historyMore = element<HTMLButtonElement>('history-more')
  const historyClear = element<HTMLButtonElement>('history-clear')
  const historyList = element('history-list')
  const importButton = element<HTMLButtonElement>('history-import-button')
  const importHash = element<HTMLInputElement>('history-hash')
  const history = createHistory(browserStorage())

  let wallet: ReturnType<typeof createWallet> | undefined
  let payments: ReturnType<typeof createPayments> | undefined
  let state: WalletState | undefined
  let submitting = false
  let handledApprovalId: string | undefined
  let walletUpdate = 0
  let balanceUpdate = 0
  let trackingUpdate = 0
  let tracked: Tracking | undefined
  let lastSubmittedHash: string | null | undefined
  let trackingTimer: number | undefined
  let historyCursor: string | undefined
  let historyNotice = ''
  let historyQuery: HistoryQuery = {}
  let currentDetails: HistoryEntry | undefined
  let importing = false

  function browserStorage() {
    try { return window.localStorage } catch { return undefined }
  }

  function fillDetails(id: string, values: string[][]) {
    const details = values.map(([label, value]) => {
      const row = document.createElement('div')
      const term = document.createElement('dt')
      const definition = document.createElement('dd')
      term.textContent = label
      definition.textContent = value
      row.append(term, definition)
      return row
    })
    element(id).replaceChildren(...details)
  }

  function dateBoundary(field: HTMLInputElement, nextDay: boolean) {
    if (!field.value) return undefined
    const date = new Date(`${field.value}T00:00:00`)
    if (nextDay) date.setDate(date.getDate() + 1)
    return date.getTime()
  }

  function renderHistory(append = false) {
    if (!append) historyList.replaceChildren()
    historyMore.hidden = true
    historyClear.hidden = true
    const label = element('history-message')
    importButton.disabled = importing || !state?.account || !networks.has(state.chainId)
    if (!state?.account) { label.textContent = 'Connect MetaMask to see your recent sends.'; return }
    const { account, chainId } = state
    if (!networks.has(chainId)) { label.textContent = 'Switch to a supported test network to see history.'; return }
    historyClear.hidden = history.getTransactionHistory(account, chainId, { limit: 1 }).items.length === 0
    try {
      const { items, nextCursor } = history.getTransactionHistory(account, chainId, {
        ...historyQuery, cursor: append ? historyCursor : undefined,
      })
      historyCursor = nextCursor
      historyMore.hidden = !nextCursor
      const emptyMessage = historyClear.hidden
        ? 'No transfers saved for this account and network.'
        : 'No saved transfers match these dates.'
      label.textContent = [historyList.childElementCount || items.length ? '' : emptyMessage, historyNotice].filter(Boolean).join(' ')
      for (const entry of items) {
        const item = document.createElement('li')
        const button = document.createElement('button')
        const summary = document.createElement('strong')
        const date = document.createElement('span')
        button.type = 'button'
        button.className = 'button history-row'
        summary.textContent = entry.action
          ? `${{ wrap: 'Wrap', unwrap: 'Unwrap', swap: 'Swap' }[entry.action]} ${entry.amount} ${entry.symbol}`
          : `${entry.amount} ${entry.symbol} to ${entry.recipient.slice(0, 8)}…${entry.recipient.slice(-4)}`
        date.textContent = new Date(entry.submittedAt).toLocaleString()
        button.append(summary, date)
        button.addEventListener('click', () => { void showTransactionDetails(entry) })
        item.append(button)
        historyList.append(item)
      }
    } catch (error) {
      label.textContent = error instanceof Error ? error.message : 'Could not read history.'
    }
  }

  async function showTransactionDetails(entry: HistoryEntry) {
    if (!payments) return
    currentDetails = entry
    const notice = element('transaction-message')
    const localValues = [['Hash', entry.hash], ['Network', networks.get(entry.chainId)?.name ?? String(entry.chainId)],
      [entry.imported ? 'Mined at' : 'Submitted', new Date(entry.submittedAt).toLocaleString()]]
    const savedTransfer = [['From', entry.from], ['Recipient', entry.recipient], ['Requested', `${entry.amount} ${entry.symbol}`]]
    fillDetails('transaction-details', [...localValues, ...savedTransfer])
    notice.textContent = 'Looking up on-chain details…'
    transactionDialog.showModal()
    try {
      const details = await payments.getTransactionDetails(entry.chainId, entry.hash)
      if (currentDetails !== entry || !transactionDialog.open) return
      const status = { pending: 'Pending', confirmed: 'Mined successfully', reverted: 'Mined but reverted', 'not-found': 'Not found on this network' }
      const transfer = details.transfer
      fillDetails('transaction-details', [...localValues, ...(transfer ? [
        ['From', transfer.from], ['Recipient', transfer.recipient], ['Requested', `${transfer.amount} ${transfer.symbol}`],
      ] : savedTransfer), ['Status', status[details.status]], ['Fee paid', details.feeEth === null ? 'Not available' : `${details.feeEth} ETH`]])
      notice.textContent = details.status === 'not-found' ? 'These are the saved submission details. The node could not find this hash.'
        : transfer ? '' : 'The transfer fields shown are from the local submission record.'
    } catch (error) {
      if (currentDetails === entry && transactionDialog.open) {
        notice.textContent = `Showing saved submission. Status and fee unavailable. ${getWalletMessage(error, 'Try again later.')}`
      }
    }
  }

  function message(id: string, text: string, tone = '') {
    const target = element(id)
    target.hidden = !text
    target.textContent = text
    target.classList.toggle('error', tone === 'error')
    target.classList.toggle('success', tone === 'success')
  }

  function updateSendButton() {
    prepareButton.disabled = !state?.account || !networks.has(state.chainId) || submitting
    prepareButton.textContent = submitting ? 'Waiting for MetaMask…' : 'Send with MetaMask'
  }

  async function refreshBalance() {
    const update = ++balanceUpdate
    const label = element('balance')
    if (!state?.account || !payments) { label.textContent = 'Connect to see your balance.'; return }
    if (!networks.has(state.chainId)) { label.textContent = 'Switch to a supported test network to see your balance.'; return }
    label.textContent = 'Checking balance…'
    try {
      const balance = await payments.getBalance(assetField.value)
      if (update === balanceUpdate) label.textContent = `Available: ${balance.amount} ${balance.symbol}`
    } catch {
      if (update === balanceUpdate) label.textContent = 'Balance could not be read. Check the connection in MetaMask.'
    }
  }

  function renderWallet() {
    const network = state ? networks.get(state.chainId) : undefined
    const account = state?.account
    element('wallet-detail').textContent = network && account ? `Active network: ${network.name}` : account
      ? 'Switch MetaMask to Sepolia or Local Anvil.' : 'Sepolia and Local Anvil'
    connectButton.textContent = account ? 'Connected' : 'Connect MetaMask'
    connectButton.disabled = Boolean(account)
    const previousAsset = assetField.value
    const assets = network?.assets ?? [{ id: 'eth', symbol: 'ETH' }]
    assetField.replaceChildren(...assets.map((asset) => new Option(asset.symbol, asset.id)))
    if (assets.some((asset) => asset.id === previousAsset)) assetField.value = previousAsset
    if (network && !tracked) statusNetwork.value = String(network.id)
    element('wallet-account').hidden = !account || !network
    element('receive-address').textContent = account ?? ''
    copyButton.disabled = !account || !network
    element<HTMLButtonElement>('refresh-wallet-balance').disabled = !account || !network
    message('receive-message', '')
    updateSendButton()
    void refreshBalance()
    renderHistory()
  }

  async function refreshWallet(refreshSnapshot = false) {
    if (!wallet) return
    const update = ++walletUpdate
    try {
      const current = await wallet.getState()
      if (update !== walletUpdate) return
      state = current
      renderWallet()
      // Claim the server-approved transfer before a balance update can rerender this component.
      await openApprovedTransfer()
      if (disposed || update !== walletUpdate) return
      let balanceWei: string | null = null
      const asset = networks.get(current.chainId)?.assets.find(asset => asset.id === 'eth')
      if (asset && current.account) {
        try { balanceWei = (await wallet.getBalance(current.account, asset)).toString() } catch { /* Retain the connection. */ }
      }
      if (update !== walletUpdate || disposed) return
      publishConnection(current.account ? { account: current.account, chainId: current.chainId, balanceWei,
        balanceObservedMs: Date.now() } : null, refreshSnapshot)
    } catch (error) {
      if (update !== walletUpdate) return
      state = undefined
      renderWallet()
      publishConnection(null)
      element('wallet-detail').textContent = getWalletMessage(error, 'Could not read MetaMask. Reload the page and try again.')
    }
  }

  function connectionKey(connection: WalletConnection | null | undefined) {
    return JSON.stringify(connection ? [connection.account, connection.chainId, connection.balanceWei] : null)
  }

  function publishConnection(connection: WalletConnection | null, refreshSnapshot = false) {
    const value = connectionKey(connection)
    if (disposed || (!refreshSnapshot && lastReportedConnection === value)) return
    lastReportedConnection = value
    latest.setStateValue('connection', connection)
  }

  function approvalKey(approval: ApprovedWalletAction) {
    return 'iceberg.wallet.approval.' + approval.id
  }

  function stopTracking() {
    trackingUpdate += 1
    window.clearTimeout(trackingTimer)
  }

  async function checkStatus() {
    if (!tracked || disposed) return
    stopTracking()
    const current = trackingUpdate
    if (!payments) { message('status-message', 'Connect MetaMask to check a transaction.', 'error'); return }
    const { chainId, hash } = tracked
    message('status-message', 'Checking the transaction…')
    try {
      const status = await payments.getTransactionStatus(chainId, hash)
      if (current !== trackingUpdate) return
      if (status === 'confirmed') {
        message('status-message', 'Confirmed on-chain.', 'success')
        void refreshBalance()
      } else if (status === 'reverted') {
        message('status-message', 'The transaction was mined but failed (reverted).', 'error')
        void refreshBalance()
      } else {
        message('status-message', 'No receipt yet. This transaction may be pending or not found on this network.')
        trackingTimer = window.setTimeout(() => { void checkStatus() }, 5000)
      }
    } catch (error) {
      if (current === trackingUpdate) message('status-message', getWalletMessage(error, 'Could not check the transaction. Try again.'), 'error')
    }
  }

  function useProvider(provider: InjectedProvider) {
    if (wallet || typeof provider.request !== 'function' || typeof provider.on !== 'function') return
    wallet = createWallet(provider)
    payments = createPayments(wallet, networks)
    wallet.watch(() => {
      payments?.invalidate()
      if (transactionDialog.open) transactionDialog.close()
      state = undefined
      renderWallet()
      void refreshWallet().then(checkStatus)
    })
    void refreshWallet().then(checkStatus)
  }

  function findLegacyWallet() {
    const injected = (window as Window & { ethereum?: InjectedProvider }).ethereum
    return injected?.providers?.find((provider) => provider.isMetaMask) ?? (injected?.isMetaMask ? injected : undefined)
  }

  window.addEventListener('eip6963:announceProvider', (event) => {
    const detail = (event as CustomEvent<AnnouncedProvider>).detail
    if (detail?.info?.rdns === 'io.metamask' && detail.provider) useProvider(detail.provider)
  }, { signal: events.signal })
  window.dispatchEvent(new Event('eip6963:requestProvider'))
  const injected = findLegacyWallet()
  if (injected) useProvider(injected)
  window.addEventListener('ethereum#initialized', () => {
    const provider = findLegacyWallet()
    if (provider) useProvider(provider)
  }, { once: true, signal: events.signal })

  connectButton.addEventListener('click', async (event) => {
    if (!event.isTrusted) return
    if (!wallet) {
      window.dispatchEvent(new Event('eip6963:requestProvider'))
      const provider = findLegacyWallet()
      if (provider) useProvider(provider)
    }
    if (!wallet) {
      element('wallet-detail').textContent = 'MetaMask was not found. Open this page in a browser with the MetaMask extension enabled.'
      return
    }
    connectButton.disabled = true
    connectButton.textContent = 'Connecting…'
    try {
      await wallet.connect()
      await refreshWallet()
    } catch (error) {
      renderWallet()
      element('wallet-detail').textContent = getWalletMessage(error, 'Could not connect to MetaMask. Try again.')
    }
  })

  element('refresh-wallet-balance').addEventListener('click', () => { void refreshWallet(true) })

  sendForm.addEventListener('input', () => {
    payments?.invalidate()
    if (!submitting) message('send-message', '')
  })
  assetField.addEventListener('change', () => { void refreshBalance() })

  sendForm.addEventListener('submit', (event) => {
    event.preventDefault()
    if (!event.isTrusted || submitting || !state?.account) return
    const fields = { recipient: recipientField.value.trim(), amount: amountField.value.trim() }
    const draft = assetField.value === 'eth' ? { action: 'sendEth', ...fields }
      : { action: 'sendToken', assetId: assetField.value, ...fields }
    void submitPayment(draft)
  })

  async function openApprovedTransfer() {
    const approval = latest.data?.approvedTransfer
    if (disposed || !state?.account || !approval || handledApprovalId === approval.id) return
    handledApprovalId = approval.id
    const key = approvalKey(approval)
    try {
      if (sessionStorage.getItem(key)) return
      // Claim synchronously so a Streamlit rerun cannot prompt MetaMask a second time.
      sessionStorage.setItem(key, 'used')
      const draft = { action: 'sendEth', recipient: approval.payload.to,
        amount: formatUnits(BigInt(approval.payload.value), 18) }
      await submitPayment(draft, approval)
    } catch (error) {
      reportApproval(approval, undefined, getWalletMessage(error, 'Could not open the approved transfer.'))
    }
  }

  function reportApproval(approval: ApprovedWalletAction, hash?: string, error?: string) {
    latest.setTriggerValue('submission', { id: approval.id, digest: approval.digest, hash, error })
  }

  async function submitPayment(draft: unknown, approval?: ApprovedWalletAction) {
    if (disposed || !payments) {
      if (approval) reportApproval(approval, undefined, 'The wallet view changed. Run the request again.')
      return
    }
    if (walletActionPending) {
      const detail = 'Finish the current MetaMask request before starting another payment.'
      message('send-message', detail, 'error')
      if (approval) reportApproval(approval, undefined, detail)
      return
    }
    walletActionPending = true
    submitting = true
    updateSendButton()
    message('send-message', 'Preparing payment…')
    try {
      const review = approval?.payload.action
        ? await payments.prepareApprovedContract(approval)
        : await payments.prepareAction(draft, approval)
      const canSubmit = () => !disposed && slot.isConnected &&
        (!approval || latest.data?.approvedTransfer?.id === approval.id)
      if (!canSubmit()) throw new Error('The wallet view or approval changed. Run the request again.')
      message('send-message', 'Confirm the payment in MetaMask.')
      const result = await payments.submitPreparedAction(review.id, canSubmit)
      const { from, recipient, amount, symbol } = review
      const tool = approval?.payload.action
      const action = tool === 'prepare_wrap_eth' ? 'wrap' : tool === 'prepare_unwrap_weth' ? 'unwrap'
        : tool === 'prepare_swap' ? 'swap' : undefined
      if (approval?.payload.action !== 'prepare_swap_allowance' &&
          !history.record({ ...result, from, recipient, amount, symbol, action, submittedAt: Date.now() })) {
        historyNotice = 'Browser storage is unavailable. Recent sends may disappear when you leave this page.'
      }
      renderHistory()
      tracked = result
      statusNetwork.value = String(result.chainId)
      statusHash.value = result.hash
      if (!approval) amountField.value = ''
      message('send-message', 'Submitted. Follow the receipt in Transaction status.', 'success')
      element<HTMLDetailsElement>('transaction-status-controls').open = true
      void checkStatus()
      if (approval) reportApproval(approval, result.hash)
    } catch (error) {
      const detail = getWalletMessage(error, 'Submission could not be verified. Check MetaMask Activity before retrying.')
      message('send-message', detail, 'error')
      if (approval) reportApproval(approval, undefined, detail)
    } finally {
      submitting = false
      walletActionPending = false
      updateSendButton()
    }
  }

  copyButton.addEventListener('click', async () => {
    try {
      if (!payments) return
      const { account } = await payments.getReceiveAddress()
      await navigator.clipboard.writeText(account)
      message('receive-message', 'Address copied.')
    } catch {
      message('receive-message', 'Could not copy. Select the address above to copy it manually.')
    }
  })

  const statusForm = element<HTMLFormElement>('status-form')
  statusForm.addEventListener('input', () => {
    tracked = undefined
    stopTracking()
    message('status-message', '')
  })
  statusForm.addEventListener('submit', (event) => {
    event.preventDefault()
    tracked = { chainId: Number(statusNetwork.value), hash: statusHash.value.trim() }
    void checkStatus()
  })

  element<HTMLFormElement>('history-form').addEventListener('submit', (event) => {
    event.preventDefault()
    historyQuery = { startTimestamp: dateBoundary(historyStart, false), endTimestamp: dateBoundary(historyEnd, true) }
    renderHistory()
  })
  element<HTMLFormElement>('history-import').addEventListener('submit', async (event) => {
    event.preventDefault()
    if (!payments || !state?.account || importing) return
    importing = true
    importButton.disabled = true
    message('history-import-message', 'Looking up the transfer…')
    try {
      const entry = await payments.lookupHistoryEntry(importHash.value.trim())
      const persisted = history.record(entry)
      historyStart.value = ''
      historyEnd.value = ''
      historyQuery = {}
      importHash.value = ''
      message('history-import-message', persisted ? 'Transfer saved. Date filters cleared.' : 'Transfer added for this session only. Browser storage is unavailable.', 'success')
    } catch (error) {
      message('history-import-message', getWalletMessage(error, 'Could not look up the transfer. Check that the network is available.'), 'error')
    } finally {
      importing = false
      renderHistory()
    }
  })
  historyMore.addEventListener('click', () => renderHistory(true))
  historyClear.addEventListener('click', () => {
    if (!state?.account || !window.confirm('Clear the saved Iceberg Wallet history for this account and network? On-chain transactions are not affected.')) return
    historyNotice = history.clear(state.account, state.chainId) ? 'Local history cleared.' : 'History cleared for this session; the saved copy could not be updated.'
    renderHistory()
  })
  transactionDialog.addEventListener('close', () => {
    currentDetails = undefined
    element('transaction-copy').textContent = 'Copy hash'
  })
  element('transaction-copy').addEventListener('click', async () => {
    const entry = currentDetails
    if (!entry) return
    try {
      await navigator.clipboard.writeText(entry.hash)
      if (currentDetails === entry) element('transaction-copy').textContent = 'Copied'
    } catch {
      if (currentDetails === entry) element('transaction-copy').textContent = 'Select hash to copy'
    }
  })

  updateSendButton()
  return {
    update(component) {
      latest = component
      const hash = latest.data?.submittedHash
      if (hash && hash !== lastSubmittedHash && hash !== tracked?.hash) {
        tracked = { chainId: 11155111, hash }
        statusNetwork.value = String(tracked.chainId)
        statusHash.value = hash
        element<HTMLDetailsElement>('transaction-status-controls').open = true
        if (state?.account) void checkStatus()
      }
      lastSubmittedHash = hash
      void openApprovedTransfer()
    },
    dispose() {
      disposed = true
      events.abort()
      stopTracking()
      payments?.invalidate()
      payments?.dispose()
      wallet?.dispose()
      view.remove()
    },
  }
}
