const FIELD_WORDMARK_D =
  'M10.51 0V-55.41Q10.51 -64.03 15.26 -68.51Q20.01 -73 29.41 -73Q31.48 -73 32.92 -72.8' +
  'Q34.37 -72.6 35.68 -72.15V-61.31Q34.98 -61.58 33.91 -61.74Q32.85 -61.91 31.45 -61.91' +
  'Q27.43 -61.91 25.54 -59.97Q23.65 -58.04 23.65 -54.43V0H10.51ZM43.3 0V-51H56.43V0H43.3Z' +
  'M1.48 -40.09V-51H47.14V-40.09H1.48ZM43.14 -58.27V-72H56.59V-58.27H43.14ZM87.31 1' +
  'Q79.13 1 73.01 -2.38Q66.9 -5.75 63.52 -11.75Q60.13 -17.75 60.13 -25.55Q60.13 -33.43 63.5 -39.38' +
  'Q66.87 -45.33 72.94 -48.66Q79.01 -52 86.99 -52Q94.68 -52 100.33 -48.83Q105.99 -45.65 109.09 -39.98' +
  'Q112.2 -34.31 112.2 -26.63Q112.2 -25.19 112.11 -23.96Q112.03 -22.73 111.83 -21.56H68.19V-30.61H101.65' +
  'L99.05 -28.3Q99.05 -35.3 95.8 -38.78Q92.56 -42.27 86.85 -42.27Q80.49 -42.27 76.87 -37.93' +
  'Q73.25 -33.6 73.25 -25.36Q73.25 -17.21 76.87 -12.97Q80.49 -8.73 87.34 -8.73Q91.29 -8.73 94.18 -10.19' +
  'Q97.07 -11.64 98.48 -14.69H110.85Q108.35 -7.39 102.35 -3.2Q96.35 1 87.31 1ZM117.73 0V-72H130.87V0H117.73Z' +
  'M176.8 0V-11.46L177.8 -11.23Q176.56 -5.65 171.58 -2.33Q166.61 1 159.68 1Q152.71 1 147.56 -2.26' +
  'Q142.41 -5.53 139.59 -11.43Q136.78 -17.33 136.78 -25.3Q136.78 -33.37 139.68 -39.37Q142.58 -45.37 147.82 -48.67' +
  'Q153.05 -51.97 160.05 -51.97Q167.33 -51.97 171.97 -48.55Q176.61 -45.12 177.68 -39.09L176.45 -38.96V-72H189.58V0H176.8Z' +
  'M163.6 -9.67Q169.54 -9.67 173.12 -13.82Q176.7 -17.97 176.7 -25.53Q176.7 -33.03 173.07 -37.17' +
  'Q169.44 -41.31 163.45 -41.31Q157.61 -41.31 154.01 -37.13Q150.41 -32.96 150.41 -25.37Q150.41 -17.84 154.01 -13.75' +
  'Q157.61 -9.67 163.6 -9.67Z';

const TICKS_D =
  'M2 6V15.2M6 10V15.2M10 10V15.2M14 10V15.2M22 10V15.2M26 10V15.2M30 6V15.2' +
  'M3.6 16.8V26M7.2 16.8V22M10.8 16.8V22M14.4 16.8V22M21.6 16.8V22M25.2 16.8V22M28.8 16.8V22';

export function FieldLogoSvg(props: { size?: 'sm' | 'md' }) {
  const isMd = props.size === 'md';
  const w = isMd ? 82.13 : 61.6;
  const h = isMd ? 25.0 : 18.75;
  const xOff = isMd ? 30.6 : 22.95;
  const yOff = isMd ? 2.37 : 1.77;
  const wmW = isMd ? 51.53 : 38.65;
  const wmH = isMd ? 20.27 : 15.21;
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox={`0 0 ${w} ${h}`}
      width={w}
      height={h}
      aria-hidden="true"
      focusable="false"
    >
      <svg x="0" y="0" width={h} height={h} viewBox="0 0 32 32" overflow="visible">
        <path d={TICKS_D} fill="none" stroke="#ecece7" stroke-width="1.6" />
        <path d="M0.5 16H31.5" fill="none" stroke="#ecece7" stroke-width="1" />
        <path d="M18 3V29" fill="none" stroke="#e0401f" stroke-width="2.4" />
      </svg>
      <svg
        x={xOff}
        y={yOff}
        width={wmW}
        height={wmH}
        viewBox="1.48 -73 188.1 74"
        overflow="visible"
      >
        <path fill="#ecece7" d={FIELD_WORDMARK_D} />
      </svg>
    </svg>
  );
}

export function WeatherglassMarkSvg(props: { size?: number }) {
  const s = props.size ?? 34;
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 36 36"
      width={s}
      height={s}
      aria-hidden="true"
      focusable="false"
    >
      <path
        d="M16 3h4v9.2a11 11 0 1 1-4 0Z"
        fill="none"
        stroke="#ffffff"
        stroke-width="2.2"
        stroke-linejoin="round"
      />
      <path
        d="M20 9.5L29 4.5"
        fill="none"
        stroke="#ffffff"
        stroke-width="2.2"
        stroke-linecap="round"
      />
      <path d="M8.4 21.5h19.2" fill="none" stroke="#ff7a66" stroke-width="2.6" />
      <path d="M9.6 25.5a9 9 0 0 0 16.8 0Z" fill="#ffffff" />
    </svg>
  );
}

export function SplitTrustDiagramSvg(props: { recorded: boolean }) {
  const modeLine = props.recorded ? '(recorded-run.v1)' : '(example-run.v1)';
  return (
    <>
      <svg
        className="diagram-svg"
        viewBox="0 0 650 356"
        width="650"
        height="356"
        role="img"
        aria-labelledby="ov-svg-t ov-svg-d"
      >
        <title id="ov-svg-t">Split trust-boundary flow around the model call</title>
        <desc id="ov-svg-d">
          Raw claim text is tokenized inside Weatherglass Mutual&apos;s sandbox trust zone,
          checked by the fail-closed outbound leak gate before crossing the boundary, and
          restored byte-for-byte on return.
        </desc>
        <rect width="650" height="356" className="svg-bg" />
        <rect x="10" y="10" width="374" height="336" className="svg-card" stroke-width="1.8" />
        <text
          x="22"
          y="31"
          font-family="Martian Mono, monospace"
          font-size="10"
          font-weight="600"
          className="svg-ink"
        >
          TRUST ZONE · WEATHERGLASS SANDBOX
        </text>
        <rect x="22" y="44" width="350" height="58" className="svg-red" stroke-width="1.5" />
        <text
          x="32"
          y="63"
          font-family="Instrument Sans, sans-serif"
          font-size="12"
          font-weight="700"
          className="svg-red-ink"
        >
          1. Raw Claim Intake (PII stays inside)
        </text>
        <text x="32" y="81" font-family="Martian Mono, monospace" font-size="9.8" className="svg-text">
          &quot;Claimant Elena V. Marlowe, SSN 384-00-9182,
        </text>
        <text x="32" y="95" font-family="Martian Mono, monospace" font-size="9.8" className="svg-text">
          {' '}claim WGM-CLM-2026-08419, ABA 075000022&quot;
        </text>
        <path d="M196 102 V120" className="svg-line" stroke-width="1.8" />
        <rect x="22" y="122" width="350" height="62" className="svg-soft" stroke-width="1.6" />
        <text
          x="32"
          y="141"
          font-family="Instrument Sans, sans-serif"
          font-size="12"
          font-weight="700"
          className="svg-ink"
        >
          2. RE2 Tokenizer + Bijective Vault
        </text>
        <text x="32" y="159" font-family="Martian Mono, monospace" font-size="9.5" className="svg-ink">
          [PER_01] [SSN_01] [CLM_01] · [\SSN_01] escaped
        </text>
        <text x="32" y="174" font-family="Martian Mono, monospace" font-size="9.5" className="svg-muted">
          Preset: SQLite WAL · Visitor: &lt;=2 KiB RAM
        </text>
        <path d="M196 184 V202" className="svg-line-red" stroke-width="2" />
        <rect x="22" y="204" width="350" height="54" className="svg-card-red" stroke-width="2" />
        <text
          x="32"
          y="223"
          font-family="Instrument Sans, sans-serif"
          font-size="12"
          font-weight="700"
          className="svg-red-ink"
        >
          3. Vault Canary + Lexical Leak Gate
        </text>
        <text x="32" y="240" font-family="Martian Mono, monospace" font-size="9.5" className="svg-text">
          canaries + lexical sweep -&gt; HTTP 422 on hit
        </text>
        <rect x="22" y="274" width="350" height="58" className="svg-ok" stroke-width="1.6" />
        <text
          x="32"
          y="293"
          font-family="Instrument Sans, sans-serif"
          font-size="12"
          font-weight="700"
          className="svg-ok-ink"
        >
          5. Exact Byte Restore + Keyed Audit Chain
        </text>
        <text x="32" y="310" font-family="Martian Mono, monospace" font-size="9.5" className="svg-text">
          SHA-256 round-trip + HMAC chain verified
        </text>
        <text x="32" y="324" font-family="Martian Mono, monospace" font-size="9.5" className="svg-ok-ink">
          unknown token -&gt; HTTP 422 fail closed
        </text>
        <line
          x1="398"
          y1="10"
          x2="398"
          y2="346"
          className="svg-line-red"
          stroke-width="3"
          stroke-dasharray="8 4"
        />
        <rect x="410" y="10" width="230" height="336" fill="#1f3354" stroke="#5a77a3" stroke-width="1.8" />
        <text x="422" y="31" font-family="Martian Mono, monospace" font-size="9.5" font-weight="600" fill="#c9d2dc">
          MODEL BOUNDARY
        </text>
        <rect x="422" y="54" width="206" height="106" fill="#15243d" stroke="#c9d2dc" stroke-width="1.3" />
        <text x="432" y="74" font-family="Instrument Sans, sans-serif" font-size="12" font-weight="700" fill="#ffffff">
          Outbound Masked Payload
        </text>
        <text x="432" y="94" font-family="Martian Mono, monospace" font-size="9.5" fill="#e6ebf1">
          &quot;Claimant [PER_01],
        </text>
        <text x="432" y="109" font-family="Martian Mono, monospace" font-size="9.5" fill="#e6ebf1">
          {' '}SSN [SSN_01], claim
        </text>
        <text x="432" y="124" font-family="Martian Mono, monospace" font-size="9.5" fill="#e6ebf1">
          {' '}[CLM_01], [BANK_01]&quot;
        </text>
        <text x="432" y="145" font-family="Martian Mono, monospace" font-size="9.5" fill="#f2c12e">
          only [TYPE_NN] tokens cross
        </text>
        <path d="M525 160 V188" stroke="#c9d2dc" stroke-width="1.8" />
        <rect x="422" y="190" width="206" height="132" className="svg-card" stroke-width="1.5" />
        <text
          x="432"
          y="210"
          font-family="Instrument Sans, sans-serif"
          font-size="12"
          font-weight="700"
          className="svg-ink"
        >
          4. Outbound Transform
        </text>
        <text x="432" y="229" font-family="Instrument Sans, sans-serif" font-size="11.5" className="svg-text">
          Presets: Qwen3-8B profile
        </text>
        <text x="432" y="244" font-family="Martian Mono, monospace" font-size="9.5" className="svg-muted">
          {modeLine}
        </text>
        <text x="432" y="266" font-family="Instrument Sans, sans-serif" font-size="11.5" className="svg-text">
          Visitor text: deterministic
        </text>
        <text x="432" y="281" font-family="Martian Mono, monospace" font-size="9.5" className="svg-red-ink">
          claim rules · NO MODEL
        </text>
        <text x="432" y="306" font-family="Martian Mono, monospace" font-size="9.5" className="svg-ink">
          emits [PER_01] [CLM_01]
        </text>
        <path d="M372 226 H420" className="svg-line-red" stroke-width="2.2" />
        <path d="M422 303 H374" className="svg-line-ok" stroke-width="2.2" />
      </svg>

      <ol className="diagram-mobile-steps" aria-label="Split trust-boundary flow">
        <li className="diagram-step-row">
          <strong>1. Raw Claim Intake (Trust Zone)</strong>
          <span className="mono">PII stays inside sandbox; visitor text capped &le; 2 KiB RAM.</span>
        </li>
        <li className="diagram-step-row">
          <strong>2. RE2 Tokenizer + Bijective Escaping</strong>
          <span className="mono">[PER_01] [SSN_01] [CLM_01] · literal [SSN_01] -&gt; [\SSN_01]</span>
        </li>
        <li className="diagram-step-row is-boundary">
          <strong>3. Vault Canary + Lexical Leak Gate</strong>
          <span className="mono">Scans unescaped payload; blocks structured hits (HTTP 422).</span>
        </li>
        <li className="diagram-step-row is-boundary">
          <strong>4. Outbound Transform (Model Boundary)</strong>
          <span className="mono">Presets: {modeLine} · Visitor: rules only (no model).</span>
        </li>
        <li className="diagram-step-row">
          <strong>5. Byte-Exact Restore + Keyed Audit</strong>
          <span className="mono">SHA-256 round-trip verified; unknown tokens fail closed.</span>
        </li>
      </ol>
    </>
  );
}
