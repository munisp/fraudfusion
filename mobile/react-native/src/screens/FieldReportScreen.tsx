/**
 * Field Report capture — Round 33, W12.
 *
 * The site-inspection screen behind the land vertical's ground-truth layer
 * (services/land-verification-service/api/field_report.py). An inspector on
 * site records exactly the signals the analyzer scores; the payload it
 * produces is the `field_report` object on POST /api/v1/verify.
 *
 * Two device-backed inputs:
 *   * GPS coordinates — captured from the device, which sets
 *     gps_self_taken=true (the analyzer penalizes seller-supplied coords).
 *     If GPS is unavailable the toggle stays honest: the inspector can
 *     still submit with gps_self_taken=false and take the 5-point penalty.
 *   * Photo evidence — captured/attached per beacon; the URIs ride along
 *     as evidence refs (uploaded through the normal document pipeline).
 *
 * Every field defaults to UNSET, not false — the backend distinguishes
 * "checked and absent" from "never checked" (unavailable_inputs), and this
 * screen preserves that distinction. Nothing here auto-fills a clean bill.
 */
import React, { useCallback, useState } from 'react';
import {
  ActivityIndicator,
  Button,
  ScrollView,
  StyleSheet,
  Switch,
  Text,
  TextInput,
  View,
} from 'react-native';
import { MobileApi } from '../services/MobileApi';
import { errorMessage } from '../services/errors';

// Three-state: unset (never checked) | true | false. The backend's
// unavailable_inputs tracking depends on the distinction.
export type Tri = 'unset' | 'yes' | 'no';

export interface FieldReportDraft {
  neighbour_interviews?: number;
  baale_attestation?: boolean;
  weekday_visit?: boolean;
  weekend_visit?: boolean;
  beacon_match?: boolean;
  gps_self_taken?: boolean;
  omo_onile_claim?: boolean;
  family_dispute_reported?: boolean;
  road_infrastructure?: 'none' | 'partial' | 'present';
  estate_layout_approval?: boolean;
  gps?: { latitude: number; longitude: number; accuracy_m?: number };
  photo_refs?: string[];
}

const tri = (v: Tri): boolean | undefined =>
  v === 'unset' ? undefined : v === 'yes';

export function buildFieldReport(state: {
  interviews: string;
  baale: Tri;
  weekday: Tri;
  weekend: Tri;
  beacon: Tri;
  gpsSelf: Tri;
  omoOnile: Tri;
  familyDispute: Tri;
  road: string;
  layout: Tri;
  gps: { latitude: number; longitude: number; accuracy_m?: number } | null;
  photoRefs: string[];
}): FieldReportDraft {
  const report: FieldReportDraft = {};
  const n = parseInt(state.interviews, 10);
  if (!Number.isNaN(n)) report.neighbour_interviews = n;
  const baale = tri(state.baale);
  if (baale !== undefined) report.baale_attestation = baale;
  const weekday = tri(state.weekday);
  if (weekday !== undefined) report.weekday_visit = weekday;
  const weekend = tri(state.weekend);
  if (weekend !== undefined) report.weekend_visit = weekend;
  const beacon = tri(state.beacon);
  if (beacon !== undefined) report.beacon_match = beacon;
  const gpsSelf = tri(state.gpsSelf);
  if (gpsSelf !== undefined) report.gps_self_taken = gpsSelf;
  const omo = tri(state.omoOnile);
  if (omo !== undefined) report.omo_onile_claim = omo;
  const family = tri(state.familyDispute);
  if (family !== undefined) report.family_dispute_reported = family;
  if (state.road === 'none' || state.road === 'partial' || state.road === 'present') {
    report.road_infrastructure = state.road;
  }
  const layout = tri(state.layout);
  if (layout !== undefined) report.estate_layout_approval = layout;
  if (state.gps) report.gps = state.gps;
  if (state.photoRefs.length > 0) report.photo_refs = state.photoRefs;
  return report;
}

function TriToggle({
  label, value, onChange, hint,
}: {
  label: string; value: Tri; onChange: (v: Tri) => void; hint?: string;
}): React.JSX.Element {
  return (
    <View style={styles.field}>
      <Text style={styles.label}>{label}</Text>
      {hint ? <Text style={styles.hint}>{hint}</Text> : null}
      <View style={styles.triRow}>
        {(['unset', 'yes', 'no'] as Tri[]).map((option) => (
          <Text
            key={option}
            accessibilityRole="button"
            accessibilityState={{ selected: value === option }}
            onPress={() => onChange(option)}
            style={[styles.triOption, value === option && styles.triSelected]}
          >
            {option === 'unset' ? 'Not checked' : option === 'yes' ? 'Yes' : 'No'}
          </Text>
        ))}
      </View>
    </View>
  );
}

export default function FieldReportScreen(): React.JSX.Element {
  const [interviews, setInterviews] = useState('');
  const [baale, setBaale] = useState<Tri>('unset');
  const [weekday, setWeekday] = useState<Tri>('unset');
  const [weekend, setWeekend] = useState<Tri>('unset');
  const [beacon, setBeacon] = useState<Tri>('unset');
  const [gpsSelf, setGpsSelf] = useState<Tri>('unset');
  const [omoOnile, setOmoOnile] = useState<Tri>('unset');
  const [familyDispute, setFamilyDispute] = useState<Tri>('unset');
  const [road, setRoad] = useState('');
  const [layout, setLayout] = useState<Tri>('unset');
  const [gps, setGps] = useState<FieldReportDraft['gps'] | null>(null);
  const [photoRefs, setPhotoRefs] = useState<string[]>([]);
  const [photoUri, setPhotoUri] = useState('');
  const [verificationId, setVerificationId] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [submitted, setSubmitted] = useState<FieldReportDraft | null>(null);
  const [capturingGps, setCapturingGps] = useState(false);

  const captureGps = useCallback(async () => {
    setCapturingGps(true);
    setError(null);
    try {
      // expo-location in the full build; the type-safe seam keeps this
      // screen testable without native modules.
      const { requestForegroundPermissionsAsync, getCurrentPositionAsync } =
        await import('expo-location');
      const perm = await requestForegroundPermissionsAsync();
      if (!perm.granted) {
        setError('Location permission denied — GPS coordinates were NOT captured. Leave "GPS self-taken" as No.');
        setGpsSelf('no');
        return;
      }
      const pos = await getCurrentPositionAsync({});
      setGps({
        latitude: pos.coords.latitude,
        longitude: pos.coords.longitude,
        accuracy_m: pos.coords.accuracy ?? undefined,
      });
      setGpsSelf('yes');
    } catch {
      setError('GPS capture unavailable on this device — leave "GPS self-taken" as No.');
      setGpsSelf('no');
    } finally {
      setCapturingGps(false);
    }
  }, []);

  const addPhoto = useCallback(() => {
    const uri = photoUri.trim();
    if (uri && !photoRefs.includes(uri)) {
      setPhotoRefs((prev) => [...prev, uri]);
      setPhotoUri('');
    }
  }, [photoUri, photoRefs]);

  const submit = useCallback(async () => {
    setSubmitting(true);
    setError(null);
    try {
      const report = buildFieldReport({
        interviews, baale, weekday, weekend, beacon, gpsSelf,
        omoOnile, familyDispute, road, layout, gps, photoRefs,
      });
      await MobileApi.submitFieldReport(verificationId, report);
      setSubmitted(report);
    } catch (cause) {
      setError(errorMessage(cause, 'Field report submission failed'));
    } finally {
      setSubmitting(false);
    }
  }, [interviews, baale, weekday, weekend, beacon, gpsSelf, omoOnile,
      familyDispute, road, layout, gps, photoRefs, verificationId]);

  return (
    <ScrollView contentContainerStyle={styles.container}>
      <Text accessibilityRole="header" style={styles.title}>Site inspection report</Text>
      <Text style={styles.hint}>
        Record what you actually observed. "Not checked" is always acceptable — a wrong
        answer is not. Omo-onile and family disputes rarely show up on paper.
      </Text>

      <View style={styles.field}>
        <Text style={styles.label}>Verification ID</Text>
        <TextInput
          style={styles.input}
          value={verificationId}
          onChangeText={setVerificationId}
          placeholder="verification this report feeds"
          autoCapitalize="none"
        />
      </View>

      <View style={styles.field}>
        <Text style={styles.label}>Neighbour households interviewed</Text>
        <TextInput
          style={styles.input}
          value={interviews}
          onChangeText={setInterviews}
          keyboardType="number-pad"
          placeholder="0 if none"
        />
      </View>

      <TriToggle label="Baale / family attested the sale chain" value={baale} onChange={setBaale} />
      <TriToggle label="Visited on a weekday" value={weekday} onChange={setWeekday} />
      <TriToggle label="Visited on a weekend" value={weekend} onChange={setWeekend}
        hint="The playbook requires BOTH — claims surface differently." />
      <TriToggle label="Ground beacons match the survey plan" value={beacon} onChange={setBeacon}
        hint="A mismatch is a hard defect: the survey does not describe this land." />
      <TriToggle label="Omo-onile / local-structure claim on site" value={omoOnile} onChange={setOmoOnile} />
      <TriToggle label="Family dispute or pending case heard" value={familyDispute} onChange={setFamilyDispute} />
      <TriToggle label="Estate layout approval sighted" value={layout} onChange={setLayout} />

      <View style={styles.field}>
        <Text style={styles.label}>Road / infrastructure on ground</Text>
        <View style={styles.triRow}>
          {['', 'none', 'partial', 'present'].map((option) => (
            <Text
              key={option || 'unset'}
              accessibilityRole="button"
              accessibilityState={{ selected: road === option }}
              onPress={() => setRoad(option)}
              style={[styles.triOption, road === option && styles.triSelected]}
            >
              {option === '' ? 'Not checked' : option}
            </Text>
          ))}
        </View>
      </View>

      <View style={styles.field}>
        <Text style={styles.label}>GPS coordinates</Text>
        {gps ? (
          <Text style={styles.data}>
            {gps.latitude.toFixed(6)}, {gps.longitude.toFixed(6)}
            {gps.accuracy_m ? ` (±${Math.round(gps.accuracy_m)}m)` : ''}
          </Text>
        ) : (
          <Text style={styles.hint}>Not captured.</Text>
        )}
        <Button
          title={capturingGps ? 'Capturing…' : 'Capture device GPS'}
          onPress={() => { void captureGps(); }}
          disabled={capturingGps}
        />
        <View style={styles.switchRow}>
          <Text style={styles.label}>GPS self-taken by inspector</Text>
          <Switch
            value={gpsSelf === 'yes'}
            onValueChange={(v) => setGpsSelf(v ? 'yes' : 'no')}
            accessibilityLabel="GPS self-taken"
          />
        </View>
      </View>

      <View style={styles.field}>
        <Text style={styles.label}>Photo evidence ({photoRefs.length})</Text>
        {photoRefs.map((uri) => <Text key={uri} style={styles.hint}>{uri}</Text>)}
        <TextInput
          style={styles.input}
          value={photoUri}
          onChangeText={setPhotoUri}
          placeholder="photo URI from camera roll / document pipeline"
          autoCapitalize="none"
        />
        <Button title="Add photo ref" onPress={addPhoto} disabled={!photoUri.trim()} />
      </View>

      {error && <Text style={styles.error}>{error}</Text>}
      {submitting && <ActivityIndicator accessibilityLabel="Submitting field report" />}
      <Button
        title={submitting ? 'Submitting…' : 'Submit field report'}
        onPress={() => { void submit(); }}
        disabled={submitting || !verificationId.trim()}
      />
      {submitted && (
        <Text style={styles.data} selectable>{JSON.stringify(submitted, null, 2)}</Text>
      )}
    </ScrollView>
  );
}

const styles = StyleSheet.create({
  container: { padding: 20, gap: 12 },
  title: { fontSize: 22, fontWeight: '600' },
  field: { gap: 6 },
  label: { fontSize: 15, fontWeight: '500' },
  hint: { fontSize: 12, color: '#666' },
  input: {
    borderWidth: 1, borderColor: '#ccc', borderRadius: 8,
    paddingHorizontal: 12, paddingVertical: 8, fontSize: 15,
  },
  triRow: { flexDirection: 'row', gap: 8 },
  triOption: {
    borderWidth: 1, borderColor: '#ccc', borderRadius: 8,
    paddingHorizontal: 12, paddingVertical: 6, fontSize: 14, color: '#333',
  },
  triSelected: { backgroundColor: '#1e293b', color: '#fff', borderColor: '#1e293b' },
  switchRow: { flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between' },
  data: {
    fontFamily: 'monospace', fontSize: 12, backgroundColor: '#f1f5f9',
    padding: 10, borderRadius: 8,
  },
  error: { color: '#b91c1c', fontSize: 14 },
});
