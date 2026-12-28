import type { ComponentChildren } from 'preact'
import { useEffect, useState } from 'preact/hooks'
import {
  call, type Config, type DeviceVerifyResult, type HistoryMode, type LANConfirmRequest, type LANConfirmResult, type OnboardingStatus,
  type OnboardingStepID, type OnboardingUpdate, type Profile, type VPNVerifyResult,
} from '../api'
import { newMullvad } from '../logic/diagnose'
import { hrefFor } from '../logic/nav'
import { defaultRetentionDays, historyModes, parseHistoryMode, profilesOf, strictWarning } from '../logic/privacy'
import type { EgressStatus, Location, Preview } from '../logic/types'
import {
  asCidr, completing, currentStep, describeCidr, deviceSteps, isEndpoint, lanProblem, nextStep, parsePlatform, platforms, splitAddress,
  stepBlocked, stepDone, wizardSteps,
} from '../logic/wizard'
import { usePair } from '../pair'
import { SharedReadOnly } from '../pair-status'
import { Card, Check, ErrorNote, Field, Grid, ListInput, Loading, Note, Num, readFile, Select, State, Tabs, Text, useAction, useFeed } from '../ui'
import { fetchPreview } from '../vpn/draft'
import { eventTime, type Event } from '../vpn/events'
import { ListReadiness, ProfilePicker } from './blocking/profile'
import { checkTone, checkWord } from './diagnostics'

interface StepProps {
  status: OnboardingStatus
  put: (s: OnboardingStatus) => void
  update: (patch: OnboardingUpdate) => Promise<void>
  /** Record this step as done and open the next. */
  advance: () => void
  busy: boolean
}

const Continue = ({ onClick, disabled, children = 'Continue' }: { onClick: () => void; disabled?: boolean; children?: ComponentChildren }) => (
  <div class="mt-3 flex justify-end"><button type="button" class="btn btn-primary" disabled={disabled} onClick={onClick}>{children}</button></div>
)

function Welcome({ status, advance, busy }: StepProps) {
  const checks = status.preflight ?? []
  return (
    <>
      <Card title="How Blind Compass keeps lookups private">
        <p class="mb-2">No single party sees both who asked and what was asked. Lookups leave through your VPN <b>Exit</b>, so only the VPN knows your connection. A <b>Relay</b> passes on a lookup it cannot read, and a <b>Resolver</b> answers it without learning who asked.</p>
        <p class="mb-1 font-medium">Have one of these ready:</p>
        <ul class="list-disc pl-5">
          <li><b>Mullvad:</b> a WireGuard private key and the tunnel IP assigned to it. Server addresses are built in.</li>
          <li><b>A WireGuard provider:</b> its <code class="font-mono">.conf</code> file, or the key, a literal <code class="font-mono">IP:port</code> endpoint, your tunnel IP and a short name for the operator.</li>
        </ul>
      </Card>
      {status.direct_egress_allowed && <Note tone="warn">Direct egress is allowed (--allow-direct-egress). A direct lookup cannot pass the VPN test; restart without that flag.</Note>}
      <Card title="Preflight checks">
        {!checks.length ? <p class="text-muted">The daemon reported no preflight checks.</p> : (
          <ul class="divide-line divide-y">
            {checks.map((c) => (
              <li key={c.id} class="py-2">
                <div class="flex flex-wrap items-center justify-between gap-2"><h3 class="text-fg!">{c.title}</h3><State tone={checkTone[c.status]}>{checkWord[c.status]}</State></div>
                <p>{c.summary}</p>
                {c.detail && <p class="text-muted text-xs whitespace-pre-line">{c.detail}</p>}
                {c.resolution && c.status !== 'ok' && <p class="text-warn mt-1">{c.resolution}</p>}
              </li>
            ))}
          </ul>
        )}
        <p class="text-muted mt-2 text-xs">Blind Compass does not stop other services or change the host network. Resolve any conflict yourself.</p>
      </Card>
      <Continue disabled={busy} onClick={advance}>Set up the VPN</Continue>
    </>
  )
}

const currentConfig = () => call<{ revision: number; config: Config }>('GET', '/config')

async function saveVPN(change: (vpn: Config['vpn']) => Config['vpn']) {
  const { revision, config } = await currentConfig()
  await call('PUT', '/config/vpn', { body: change(config.vpn), revision })
  dispatchEvent(new globalThis.Event('config-changed'))
}

function MullvadForm() {
  const config = useFeed<{ config: Config }>('/config', 10000)
  const locations = useFeed<Location[]>('/mullvad/locations', 60000)
  const saved = config.data?.config.vpn.mullvad
  const [key, setKey] = useState('')
  const [addresses, setAddresses] = useState<string[]>()
  const [country, setCountry] = useState<string>()
  const [city, setCity] = useState('')
  const [matching, setMatching] = useState<number>()
  const [done, setDone] = useState(false)
  const a = useAction()
  const hasKey = !!saved?.private_key
  const shownAddresses = addresses ?? saved?.addresses ?? []
  const places = locations.data ?? []
  const kept = [...(saved?.countries ?? []), ...(saved?.cities ?? [])]
  const countries = [...new Map(places.map((l) => [l.country, l.country_name]))].sort((x, y) => x[1].localeCompare(y[1]))
  const chosen = country ?? (kept.length ? 'keep' : '')
  const build = (old: Config['vpn']): Config['vpn'] => {
    const m = old.mullvad ?? newMullvad()
    const where = chosen === 'keep' ? {} : { countries: chosen && !city ? [chosen] : [], cities: city ? [city] : [] }
    return { ...old, mullvad: { ...m, ...where, disabled: false, private_key: key.trim() || m.private_key, addresses: shownAddresses } }
  }
  useEffect(() => {
    const vpn = config.data?.config.vpn
    if (!vpn) return
    let stale = false
    fetchPreview(build(vpn)).then((p: Preview) => !stale && setMatching(p.servers - p.profiles), () => !stale && setMatching(undefined))
    return () => void (stale = true)
  }, [chosen, city, !!config.data])
  return (
    <form class="space-y-3" onSubmit={(e) => {
      e.preventDefault()
      void a.run(async () => {
        setDone(false)
        await saveVPN(build)
        setKey('')
        setDone(true)
      })
    }}>
      <Grid>
        <Field label="WireGuard private key" hint={hasKey ? 'Stored. Leave blank to keep it.' : 'Stored encrypted and never shown again.'}>
          <Text type="password" autocomplete="new-password" value={key} onChange={setKey} required={!hasKey} />
        </Field>
        <Field label="Tunnel addresses" hint="Assigned by Mullvad to this key, e.g. 10.64.0.2/32."><ListInput value={shownAddresses} onChange={setAddresses} placeholder="10.64.0.2/32" /></Field>
        <Field label="Country (optional)">
          <Select value={chosen} onChange={(v) => (setCountry(v), setCity(''))} options={[...(kept.length ? [['keep', `Keep current selection (${kept.join(', ')})`] as [string, string]] : []), ['', 'Anywhere'], ...countries]} />
        </Field>
        {chosen && chosen !== 'keep' && (
          <Field label="City (optional)">
            <Select value={city} onChange={setCity} options={[['', 'Any city'], ...places.filter((l) => l.country === chosen).map((l): [string, string] => [l.city, l.city_name])]} />
          </Field>
        )}
      </Grid>
      {matching !== undefined && <p class="text-muted">{matching} matching Mullvad servers.</p>}
      <ErrorNote error={a.error || config.error || locations.error} />
      {done && <Note tone="ok">Saved. Waiting for a tunnel below.</Note>}
      <button class="btn" disabled={a.busy || !config.data || !shownAddresses.length}>{a.busy ? 'Saving…' : 'Save Mullvad settings'}</button>
    </form>
  )
}

function WireGuardForm() {
  const [mode, setMode] = useState<'conf' | 'manual'>('conf')
  const [name, setName] = useState('home-vpn')
  const [operator, setOperator] = useState('')
  const [conf, setConf] = useState('')
  const [manual, setManual] = useState({ private_key: '', public_key: '', endpoint: '', addresses: [] as string[] })
  const [done, setDone] = useState('')
  const a = useAction()
  const endpointBad = mode === 'manual' && !!manual.endpoint && !isEndpoint(manual.endpoint)
  return (
    <form class="space-y-3" onSubmit={(e) => {
      e.preventDefault()
      if (endpointBad) return
      void a.run(async () => {
        setDone('')
        if (mode === 'conf') {
          const { revision } = await currentConfig()
          const r = await call<{ warnings: string[] | null }>('POST', '/wireguard/import', { body: { text: conf, name, operator }, revision })
          dispatchEvent(new globalThis.Event('config-changed'))
          setConf('')
          setDone([`Imported ${name}.`, ...(r.warnings ?? [])].join('\n'))
        } else {
          const profile: Profile = {
            name, operator, jurisdiction: '', preshared_key: '', ...manual, endpoint: manual.endpoint.trim(),
            allowed_ips: ['0.0.0.0/0', '::/0'], mtu: 1420, persistent_keepalive: 25, disabled: false,
          }
          await saveVPN((vpn) => {
            if (vpn.profiles?.some((p) => p.name === name)) throw new Error(`A profile named ${name} already exists. Choose another name, or edit it under VPN & Routes.`)
            return { ...vpn, profiles: [...(vpn.profiles ?? []), profile] }
          })
          setManual({ private_key: '', public_key: '', endpoint: '', addresses: [] })
          setDone(`Saved ${name}.`)
        }
      })
    }}>
      <Select label="How to add the profile" value={mode} onChange={(v) => setMode(v === 'manual' ? 'manual' : 'conf')} options={[['conf', 'Upload or paste a .conf file'], ['manual', 'Enter the fields myself']]} />
      <Grid>
        <Field label="Profile name"><Text value={name} onChange={setName} required /></Field>
        <Field label="Operator" hint="A short name for the VPN company, so no operator sees two hops."><Text value={operator} onChange={setOperator} required placeholder="proton" /></Field>
      </Grid>
      {mode === 'conf' ? (
        <>
          <Field label=".conf file"><input type="file" accept=".conf,text/plain" onChange={(e) => readFile(e, setConf)} /></Field>
          <textarea class="font-mono text-xs" rows={8} aria-label="wg-quick configuration" placeholder="…or paste the file here" spellcheck={false} value={conf} onInput={(e) => setConf(e.currentTarget.value)} required />
          <p class="text-muted text-xs">The Endpoint line must be a literal IP:port, not a hostname.</p>
        </>
      ) : (
        <Grid>
          <Field label="Private key"><Text type="password" autocomplete="new-password" value={manual.private_key} onChange={(private_key) => setManual({ ...manual, private_key })} required /></Field>
          <Field label="Peer public key"><Text value={manual.public_key} onChange={(public_key) => setManual({ ...manual, public_key })} required /></Field>
          <Field label="Endpoint" hint={endpointBad ? 'Use a literal IP:port; hostnames are not allowed.' : 'IP:port, e.g. 203.0.113.5:51820.'}><Text value={manual.endpoint} onChange={(endpoint) => setManual({ ...manual, endpoint })} aria-invalid={endpointBad} required /></Field>
          <Field label="Tunnel addresses"><ListInput value={manual.addresses} onChange={(addresses) => setManual({ ...manual, addresses })} placeholder="10.2.0.2/32" /></Field>
        </Grid>
      )}
      <ErrorNote error={a.error} />
      {done && <Note tone="ok">{done}</Note>}
      <button class="btn" disabled={a.busy || endpointBad || (mode === 'manual' && !manual.addresses.length)}>{a.busy ? 'Saving…' : 'Save WireGuard profile'}</button>
    </form>
  )
}

function Vpn({ status, put, advance, busy }: StepProps) {
  const { sharedReadOnly } = usePair()
  const [source, setSource] = useState<'mullvad' | 'wireguard'>('mullvad')
  const egress = useFeed<EgressStatus>('/egress', 3000)
  const events = useFeed<Event[]>('/events?limit=100', 4000)
  const [result, setResult] = useState<VPNVerifyResult>()
  const a = useAction()
  const recent = [...(events.data ?? [])].sort((x, y) => Date.parse(y.last) - Date.parse(x.last)).slice(0, 5)
  const verified = status.state.vpn_verified
  return (
    <>
      <Card title="Configure your VPN">
        <SharedReadOnly />
        <Tabs label="VPN type" class="mb-3" tabs={[['mullvad', 'Mullvad'], ['wireguard', 'Other WireGuard']]} current={source} onSelect={setSource} />
        <fieldset class="min-w-0" disabled={sharedReadOnly}>{source === 'mullvad' ? <MullvadForm /> : <WireGuardForm />}</fieldset>
      </Card>
      <Card title="Verify a lookup through the VPN">
        {!egress.data ? <Loading error={egress.error} /> : (
          <ul class="mb-2">
            {egress.data.tunnels.length === 0 && <li class="text-muted">No Tunnel yet.</li>}
            {egress.data.tunnels.map((t) => (
              <li key={t.id} class="flex flex-wrap items-center gap-2">
                <State tone={t.state === 'active' ? 'ok' : t.state === 'connecting' || t.state === 'verifying' ? 'busy' : 'bad'}>{t.state}</State>
                <span class="font-mono">{t.name}</span>
                {t.last_error && <span class="text-bad [overflow-wrap:anywhere]">{t.last_error}</span>}
              </li>
            ))}
          </ul>
        )}
        {egress.data?.tunnels.some((t) => t.fault?.code === 'slow_routes') && !egress.data.healthy && (
          <p class="mb-2">Choose a closer VPN location or check <a href={hrefFor('routes')}>VPN &amp; Routes</a> → Settings → Latency limit. Save your changes and wait for an active tunnel before testing again.</p>
        )}
        {recent.length > 0 && (
          <ul class="text-muted mb-2 text-xs" aria-label="Recent events">
            {recent.map((e) => <li key={e.id} class={e.level === 'error' ? 'text-bad' : e.level === 'warn' ? 'text-warn' : ''}>{eventTime(e.last)} · {e.message}</li>)}
          </ul>
        )}
        <button type="button" class="btn btn-primary" disabled={a.busy} onClick={() => void a.run(async () => {
          setResult(undefined)
          const r = await call<VPNVerifyResult>('POST', '/onboarding/verify-vpn', { body: {} })
          setResult(r)
          put(r.onboarding)
        })}>
          {a.busy ? 'Looking up…' : 'Verify fresh lookup through VPN'}
        </button>
        <ErrorNote error={a.error} />
        {result?.ok && !result.direct_rejected && (
          <Note tone="ok">
            {[`Verified: ${result.name} → ${(result.answers ?? []).join(', ') || result.rcode || 'answered'} in ${Math.round(result.total_ms)} ms`,
              `Tunnel: ${result.tunnel ?? '—'} (${result.vpn_operator ?? 'VPN'})`,
              `Relay: ${result.relay ?? '—'} (${result.relay_operator ?? '—'})`,
              `Resolver: ${result.resolver ?? '—'} (${result.resolver_operator ?? '—'})`].join('\n')}
          </Note>
        )}
        {result && (!result.ok || result.direct_rejected) && (
          <Note tone="bad">
            {[result.diagnosis || (result.direct_rejected ? 'The lookup did not go through a VPN, so it does not count.' : 'The lookup failed.'), ...(result.hints ?? []).map((h) => `• ${h}`)].join('\n')}
          </Note>
        )}
        {!result && verified && <Note tone="ok">A lookup through the VPN has been verified.</Note>}
      </Card>
      <Continue disabled={busy || !verified} onClick={advance} />
    </>
  )
}

function DnsPrivacy({ status, put, advance, busy }: StepProps) {
  const { sharedReadOnly } = usePair()
  const s = status.state
  const saved = splitAddress(s.lan_dns_address ?? '')
  const [ip, setIP] = useState(saved.ip || status.suggested_lan_ip || '')
  const [port, setPort] = useState(saved.port ?? (status.suggested_port || 53))
  const [cidrs, setCidrs] = useState(s.lan_dns_cidrs ?? status.suggested_cidrs ?? [])
  const [profile, setProfile] = useState(s.protection_profile || 'balanced')
  const [history, setHistory] = useState<HistoryMode>(parseHistoryMode(s.query_history_mode || status.current_history_mode))
  const [days, setDays] = useState(status.current_retention_days || defaultRetentionDays)
  const [confirmed, setConfirmed] = useState(false)
  const [result, setResult] = useState<LANConfirmResult>()
  const a = useAction()
  const profiles = profilesOf(status.profiles)
  const request: LANConfirmRequest = {
    confirmed, listen_ip: ip.trim(), port, allowed_cidrs: cidrs.map(asCidr), protection_profile: profile, query_history_mode: history,
    retention_days: history === 'persistent' ? days : undefined,
  }
  const problem = lanProblem(request)
  // Editing the address or who may ask needs a fresh confirmation.
  const edit = <T,>(set: (v: T) => void) => (v: T) => (set(v), setConfirmed(false))
  const failed = !!result && (!result.ok || !!result.listener_error)
  return (
    <>
      <SharedReadOnly />
      <fieldset class="min-w-0" disabled={sharedReadOnly}>
        <Card title="Where DNS will answer">
          <p class="mb-2">Blind Compass will answer DNS (TCP and UDP) at <b class="font-mono">{ip || '…'}</b> port <b class="font-mono">{port}</b>, only for the networks and devices below. Nothing is enabled until you confirm.</p>
          <Grid>
            <Field label="Listen IP address" hint="This machine’s address on your home network."><Text value={ip} onChange={edit(setIP)} class="font-mono" /></Field>
            <Field label="Port" hint="Devices and routers use 53."><Num min={1} value={port} onChange={edit(setPort)} /></Field>
            <Field label="Allowed networks and devices" hint="CIDR networks or single IP addresses."><ListInput value={cidrs} onChange={edit(setCidrs)} /></Field>
          </Grid>
          <ul class="text-muted mt-2 list-disc pl-5">{cidrs.map((c) => <li key={c}>{describeCidr(c)}</li>)}</ul>
        </Card>
        <Card title="Protection profile">
          <ProfilePicker name="wizard-profile" profiles={profiles} value={profile} onSelect={setProfile} />
          {profile === 'strict' && <Note tone="warn">{profiles.find((p) => p.id === 'strict')?.warning || strictWarning}</Note>}
          <div class="mt-2"><ListReadiness status={status} /></div>
        </Card>
        <Card title="Query history privacy">
          {historyModes.map((m) => (
            <label key={m.id} class="touch flex min-h-7 items-start gap-2 py-0.5">
              <input type="radio" class="mt-1" name="wizard-history" checked={history === m.id} onChange={() => setHistory(m.id)} />
              <span><b class="font-medium">{m.name}</b><span class="text-muted block">{m.description}</span></span>
            </label>
          ))}
          {history === 'persistent' && (
            <>
              <div class="w-40"><Field label="Retention (days)"><Num min={1} value={days} onChange={setDays} /></Field></div>
              <Note tone="warn">Query names and client addresses will be written to disk, where they can be recovered later.</Note>
            </>
          )}
        </Card>
        <Check label="I confirm enabling DNS on this LAN address and network" value={confirmed} onChange={setConfirmed} />
        {problem && <p class="text-muted">{problem}</p>}
        <ErrorNote error={a.error} />
        {failed && (
          <Note tone="bad">
            {[result.listener_error || 'The DNS listener did not start.', 'Check that the address belongs to this machine and that no other DNS service (for example systemd-resolved or dnsmasq) uses the port. Blind Compass will not stop it for you. Change the settings and confirm again.'].join('\n')}
          </Note>
        )}
        {result && !failed && <Note tone="ok">DNS is listening on {result.listener_address}.</Note>}
        <button type="button" class="btn btn-primary mt-2" disabled={a.busy || !!problem} onClick={() => void a.run(async () => {
          setResult(undefined)
          const r = await call<LANConfirmResult>('POST', '/onboarding/confirm-lan-dns', { body: request })
          setResult(r)
          put(r.onboarding)
          dispatchEvent(new globalThis.Event('config-changed'))
        })}>
          {a.busy ? 'Enabling…' : 'Confirm & enable LAN DNS'}
        </button>
      </fieldset>
      <Continue disabled={busy || !s.lan_dns_confirmed || failed} onClick={advance} />
    </>
  )
}

const lanIP = (status: OnboardingStatus) => splitAddress(status.state.lan_dns_address || status.suggested_lan_ip || '').ip || 'the Blind Compass IP address'

function DeviceTest({ status, put, update, advance, busy }: StepProps) {
  const s = status.state
  const [platform, setPlatform] = useState(parsePlatform(s.device_platform))
  const [previous, setPrevious] = useState(s.previous_dns ?? '')
  const [device, setDevice] = useState(s.test_device_ip || status.caller_ip || '')
  const [result, setResult] = useState<DeviceVerifyResult>()
  const [recorded, setRecorded] = useState(!!s.previous_dns)
  const a = useAction()
  const ip = lanIP(status)
  const port = splitAddress(s.lan_dns_address ?? '').port
  const steps = deviceSteps(platform, ip, previous)
  const record = () => a.run(async () => {
    await update({ device_platform: platform, previous_dns: previous, test_device_ip: device })
    setRecorded(!!previous.trim())
  })
  return (
    <>
      <Card title="1. Write down the current DNS setting">
        <Grid>
          <Field label="Device type"><Select value={platform} options={[...platforms]} onChange={(v) => setPlatform(parsePlatform(v))} /></Field>
          <Field label="Previous DNS settings" hint="e.g. Automatic (DHCP), or your router’s IP address."><Text value={previous} onChange={(v) => (setPrevious(v), setRecorded(false))} /></Field>
        </Grid>
        <button type="button" class="btn mt-2" disabled={a.busy || !previous.trim()} onClick={() => void record()}>Save this record</button>
        {recorded && <span role="status" class="text-ok ml-2">Saved.</span>}
      </Card>
      {port !== undefined && port !== 53 && <Note tone="warn">DNS listens on port {port}. Most devices can only use port 53.</Note>}
      <div class="grid grid-cols-1 gap-x-3 lg:grid-cols-2">
        <Card title="2. Point this one device at Blind Compass">
          <p class="mb-1">DNS server: <b class="font-mono">{ip}</b></p>
          <ol class="list-decimal space-y-1 pl-5">{steps.use.map((x) => <li key={x}>{x}</li>)}</ol>
        </Card>
        <Card title="How to undo / restore previous DNS">
          <ol class="list-decimal space-y-1 pl-5">{steps.undo.map((x) => <li key={x}>{x}</li>)}</ol>
        </Card>
      </div>
      <Card title="3. Confirm the lookup arrived">
        <p class="text-muted mb-2">On that device, open a website you have not visited recently, then confirm. The address below is pre-filled with the device you are using now.</p>
        <div class="max-w-xs"><Field label="Test device IP address"><Text value={device} onChange={setDevice} class="font-mono" /></Field></div>
        <button type="button" class="btn btn-primary mt-2" disabled={a.busy || !device.trim()} onClick={() => void a.run(async () => {
          await update({ test_device_ip: device.trim() })
          const r = await call<DeviceVerifyResult>('POST', '/onboarding/verify-device', { body: { client_ip: device.trim(), device_platform: platform, previous_dns: previous } })
          setResult(r)
          put(r.onboarding)
        })}>
          {a.busy ? 'Checking…' : 'Confirm lookup reached Blind Compass'}
        </button>
        <ErrorNote error={a.error} />
        {result && <Note tone={result.verified ? 'ok' : 'warn'}>{result.message}</Note>}
        {!result && s.device_verified && <Note tone="ok">A lookup from {s.device_verified_client || 'the test device'} reached Blind Compass.</Note>}
      </Card>
      <Continue disabled={busy || !s.device_verified} onClick={advance} />
    </>
  )
}

function Router({ status, update, busy }: StepProps) {
  const s = status.state
  const [previous, setPrevious] = useState(s.router_previous_dns ?? '')
  const [saved, setSaved] = useState(false)
  const a = useAction()
  const ip = lanIP(status)
  return (
    <>
      <Card title="Record your router’s current setting">
        <div class="max-w-sm"><Field label="Router’s previous DHCP DNS setting (optional)"><Text value={previous} onChange={(v) => (setPrevious(v), setSaved(false))} /></Field></div>
        <button type="button" class="btn mt-2" disabled={a.busy} onClick={() => void a.run(async () => (await update({ router_previous_dns: previous }), setSaved(true)))}>Save this record</button>
        {saved && <span role="status" class="text-ok ml-2">Saved.</span>}
      </Card>
      <Card title="Point your router at Blind Compass">
        <p class="mb-1">You make this change yourself; Blind Compass never changes router settings.</p>
        <ol class="list-decimal space-y-1 pl-5">
          <li>Make sure this machine keeps the address <b class="font-mono">{ip}</b> (a DHCP reservation or a static address).</li>
          <li>Sign in to your router and open its LAN or DHCP settings (not the internet/WAN DNS settings).</li>
          <li>Set the DHCP DNS server to <b class="font-mono">{ip}</b>. Leave no second public DNS server, or devices may use it to go around Blind Compass.</li>
          <li>Save. Devices pick up the change when they reconnect.</li>
        </ol>
      </Card>
      <Card title="Router rollback">
        <ol class="list-decimal space-y-1 pl-5">
          <li>Open the same LAN DHCP settings.</li>
          <li>Restore {previous.trim() ? <b>{previous.trim()}</b> : 'the previous DNS setting (often blank or “automatic”)'}.</li>
          <li>Save, then reconnect your devices or restart the router.</li>
          <li>If you cannot reach the router by name, use its IP address.</li>
        </ol>
      </Card>
      <ErrorNote error={a.error} />
      <Continue disabled={busy || a.busy} onClick={() => void a.run(async () => {
        await update({ router_previous_dns: previous, completed: true, completed_steps: completing(s, 'router') })
        location.hash = hrefFor('overview')
      })}>Finish setup</Continue>
    </>
  )
}

const panels: Record<OnboardingStepID, (p: StepProps) => ComponentChildren> = {
  welcome: Welcome, vpn: Vpn, dns_privacy: DnsPrivacy, device_test: DeviceTest, router: Router,
}

export function Wizard() {
  const feed = useFeed<OnboardingStatus>('/onboarding', 10000)
  const [asked, setAsked] = useState<OnboardingStepID>()
  const a = useAction()
  const status = feed.data
  if (!status) return <Loading error={feed.error} />
  const state = status.state
  const current = currentStep(state, asked)
  const Panel = panels[current]
  const update = async (patch: OnboardingUpdate) => feed.put(await call<OnboardingStatus>('PUT', '/onboarding', { body: patch }))
  const open = (id: OnboardingStepID) => {
    setAsked(id)
    void a.run(() => update({ current_step: id }))
  }
  const advance = () => void a.run(async () => {
    const next = nextStep(current)
    await update({ started: true, dismissed: false, current_step: next, completed_steps: completing(state, current) })
    setAsked(next)
    document.getElementById('content')?.scrollTo(0, 0)
  })
  const remaining = wizardSteps.filter((s) => !stepDone(state, s.id)).length
  return (
    <div class="mx-auto max-w-4xl">
      <nav aria-label="Setup steps" class="mb-3">
        <ol class="grid grid-cols-1 gap-1.5 sm:grid-cols-5">
          {wizardSteps.map((s, i) => {
            const done = stepDone(state, s.id)
            const blocked = stepBlocked(state, s.id)
            return (
              <li key={s.id}>
                <button type="button" class={`btn h-full w-full justify-start py-1 text-left whitespace-normal! ${s.id === current ? 'border-accent!' : ''}`} aria-current={s.id === current ? 'step' : undefined} disabled={!!blocked} title={blocked || undefined} onClick={() => open(s.id)}>
                  <span class={`font-mono ${done ? 'text-ok' : 'text-muted'}`} aria-hidden="true">{done ? '✓' : i + 1}</span>
                  <span>{s.title}<span class="sr-only">{done ? ' (completed)' : s.id === current ? ' (current)' : ' (remaining)'}</span></span>
                </button>
              </li>
            )
          })}
        </ol>
        <p class="text-muted mt-1 text-xs">
          {state.completed ? 'Setup is finished. You can revisit any step.' : `${remaining} of ${wizardSteps.length} steps remaining. Progress is saved.`}
          {!state.device_verified && ' Whole-network instructions unlock after one device is verified.'}
        </p>
      </nav>
      <ErrorNote error={a.error || feed.error} />
      <Panel key={current} status={status} put={feed.put} update={update} advance={advance} busy={a.busy} />
    </div>
  )
}
