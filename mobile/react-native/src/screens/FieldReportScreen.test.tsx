/**
 * W12: FieldReportScreen payload-builder tests.
 *
 * The contract with the backend analyzer: "Not checked" inputs are ABSENT
 * from the payload (never false), so unavailable_inputs stays honest.
 */
import { buildFieldReport } from './FieldReportScreen';

const base = {
  interviews: '',
  baale: 'unset' as const,
  weekday: 'unset' as const,
  weekend: 'unset' as const,
  beacon: 'unset' as const,
  gpsSelf: 'unset' as const,
  omoOnile: 'unset' as const,
  familyDispute: 'unset' as const,
  road: '',
  layout: 'unset' as const,
  gps: null,
  photoRefs: [] as string[],
};

describe('buildFieldReport', () => {
  it('empty form produces an empty report — nothing auto-filled', () => {
    expect(buildFieldReport(base)).toEqual({});
  });

  it('unset fields are absent, not false', () => {
    const report = buildFieldReport({ ...base, omoOnile: 'unset' });
    expect('omo_onile_claim' in report).toBe(false);
  });

  it('yes/no map to true/false', () => {
    const report = buildFieldReport({ ...base, omoOnile: 'yes', beacon: 'no' });
    expect(report.omo_onile_claim).toBe(true);
    expect(report.beacon_match).toBe(false);
  });

  it('parses neighbour interview count', () => {
    expect(buildFieldReport({ ...base, interviews: '3' }).neighbour_interviews).toBe(3);
    expect('neighbour_interviews' in buildFieldReport({ ...base, interviews: 'abc' })).toBe(false);
  });

  it('GPS capture sets coordinates and gps_self_taken', () => {
    const report = buildFieldReport({
      ...base,
      gpsSelf: 'yes',
      gps: { latitude: 6.5244, longitude: 3.3792, accuracy_m: 12 },
    });
    expect(report.gps?.latitude).toBeCloseTo(6.5244);
    expect(report.gps_self_taken).toBe(true);
  });

  it('road accepts only the enum values', () => {
    expect(buildFieldReport({ ...base, road: 'present' }).road_infrastructure).toBe('present');
    expect('road_infrastructure' in buildFieldReport({ ...base, road: 'paved-ish' })).toBe(false);
  });

  it('photo refs ride along only when present', () => {
    expect('photo_refs' in buildFieldReport(base)).toBe(false);
    const report = buildFieldReport({ ...base, photoRefs: ['file:///beacon1.jpg'] });
    expect(report.photo_refs).toEqual(['file:///beacon1.jpg']);
  });
});
