import React, { useCallback, useState } from 'react';
import {
  ActivityIndicator,
  StyleSheet,
  Text,
  TextInput,
  TouchableOpacity,
  View,
} from 'react-native';
import { PublicVerdict, VerificationService } from '../services/VerificationService';

/**
 * Verify any FraudFusion code (ticket / product / payee) — Round 65.
 * Public surface: no login required, so a buyer can verify before paying.
 */

type UiState =
  | { kind: 'idle' }
  | { kind: 'loading' }
  | { kind: 'done'; verdict: PublicVerdict }
  | { kind: 'error' };

const VERDICT_LABEL: Record<string, { label: string; tone: 'ok' | 'bad' | 'warn' }> = {
  admit: { label: 'GENUINE', tone: 'ok' },
  genuine: { label: 'GENUINE', tone: 'ok' },
  payee_ok: { label: 'VERIFIED PAYEE', tone: 'ok' },
  already_scanned: { label: 'ALREADY USED', tone: 'bad' },
  not_sold_yet: { label: 'NOT YET SOLD', tone: 'warn' },
  reject: { label: 'COUNTERFEIT', tone: 'bad' },
  reject_refunded: { label: 'REFUNDED', tone: 'bad' },
  reject_voided: { label: 'VOID', tone: 'bad' },
  stop_sale: { label: 'RECALLED', tone: 'bad' },
  suspicious_clone_pattern: { label: 'SUSPECT', tone: 'warn' },
};

export default function VerifyCodeScreen(): React.JSX.Element {
  const [code, setCode] = useState('');
  const [state, setState] = useState<UiState>({ kind: 'idle' });

  const onVerify = useCallback(async () => {
    const trimmed = code.trim();
    if (!trimmed) return;
    setState({ kind: 'loading' });
    try {
      const verdict = await VerificationService.verifyCode(trimmed);
      setState({ kind: 'done', verdict });
    } catch {
      setState({ kind: 'error' });
    }
  }, [code]);

  const meta = state.kind === 'done'
    ? (VERDICT_LABEL[state.verdict.verdict] ?? VERDICT_LABEL.reject)
    : null;

  return (
    <View style={styles.root}>
      <Text style={styles.title}>Verify a code</Text>
      <Text style={styles.sub}>
        Tickets, products, payees — the verdict comes from the server, never
        from the QR itself.
      </Text>
      <TextInput
        style={styles.input}
        placeholder="Paste the FF1.… code"
        placeholderTextColor="#8a93a0"
        autoCapitalize="none"
        autoCorrect={false}
        value={code}
        onChangeText={setCode}
        accessibilityLabel="Code input"
      />
      <TouchableOpacity
        style={styles.button}
        onPress={onVerify}
        disabled={state.kind === 'loading'}
        accessibilityRole="button"
        accessibilityLabel="Verify code"
      >
        {state.kind === 'loading'
          ? <ActivityIndicator color="#0C2A21" />
          : <Text style={styles.buttonText}>Verify</Text>}
      </TouchableOpacity>

      {state.kind === 'done' && meta && (
        <View style={[styles.result, meta.tone === 'ok' && styles.ok,
                      meta.tone === 'bad' && styles.bad,
                      meta.tone === 'warn' && styles.warn]}>
          <Text style={styles.verdict}>{meta.label}</Text>
          {!!state.verdict.detail && (
            <Text style={styles.detail}>{state.verdict.detail}</Text>
          )}
        </View>
      )}
      {state.kind === 'error' && (
        <View style={[styles.result, styles.warn]}>
          <Text style={styles.verdict}>UNVERIFIED</Text>
          <Text style={styles.detail}>
            Verification service unreachable — check your connection.
          </Text>
        </View>
      )}
    </View>
  );
}

const styles = StyleSheet.create({
  root: { flex: 1, backgroundColor: '#0C2A21', padding: 20 },
  title: { color: '#f2f5f3', fontSize: 24, fontWeight: '800', marginTop: 12 },
  sub: { color: '#c8d2cc', fontSize: 14, lineHeight: 20, marginTop: 8 },
  input: {
    marginTop: 20, backgroundColor: 'rgba(255,255,255,0.06)',
    borderColor: 'rgba(255,255,255,0.12)', borderWidth: 1,
    borderRadius: 12, padding: 14, color: '#f2f5f3', fontSize: 15,
  },
  button: {
    marginTop: 12, backgroundColor: '#D9B65C', borderRadius: 12,
    padding: 16, alignItems: 'center',
  },
  buttonText: { color: '#0C2A21', fontSize: 16, fontWeight: '700' },
  result: { marginTop: 24, borderRadius: 18, padding: 24, alignItems: 'center',
            borderWidth: 1 },
  ok: { borderColor: '#22c07a', backgroundColor: 'rgba(34,192,122,0.08)' },
  bad: { borderColor: '#ff5c4d', backgroundColor: 'rgba(255,92,77,0.08)' },
  warn: { borderColor: '#ffc24d', backgroundColor: 'rgba(255,194,77,0.08)' },
  verdict: { color: '#f2f5f3', fontSize: 28, fontWeight: '800' },
  detail: { color: '#c8d2cc', fontSize: 14, marginTop: 8, textAlign: 'center' },
});
