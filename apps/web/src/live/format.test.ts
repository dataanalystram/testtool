import { basisPoints, bucketRows, defaultRemindAt, formatDecimal, formatMinor, isFactBased, moneyList } from "./format";

test("minor units format exactly per currency exponent", () => {
  expect(formatMinor(4_800_000, "EUR")).toBe("EUR 48,000.00");
  expect(formatMinor(1_250_000, "GBP")).toBe("GBP 12,500.00");
  expect(formatMinor(5, "EUR")).toBe("EUR 0.05");
  expect(formatMinor(-120, "EUR")).toBe("-EUR 1.20");
  expect(formatMinor(1234, "JPY")).toBe("JPY 1,234");
  expect(moneyList({ GBP: 100, EUR: 200 })).toEqual(["EUR 2.00", "GBP 1.00"]);
  expect(moneyList({})).toEqual([]);
});

test("decimal strings truncate (never round up) and keep sign", () => {
  expect(formatDecimal("4800000.000000")).toBe("4,800,000.00");
  expect(formatDecimal("960.999999")).toBe("960.99");
  expect(formatDecimal("-1.5")).toBe("-1.50");
  expect(formatDecimal(null)).toBe("—");
  expect(formatDecimal("n/a")).toBe("n/a");
  expect(formatDecimal("12", 0)).toBe("12");
});

test("ledger buckets stay separate per currency", () => {
  const rows = bucketRows({
    GBP: { fact_certified: "0", fact_uncertified: "10.5", estimated: "0", entries: 1 },
    EUR: { fact_certified: "960.000000", fact_uncertified: "0", estimated: "4800.000000", entries: 2 },
  });
  expect(rows.map((r) => r.currency)).toEqual(["EUR", "GBP"]);
  expect(rows[0]).toEqual({ currency: "EUR", factCertified: "960.00", factUncertified: "0.00", estimated: "4,800.00", entries: 2 });
  expect(bucketRows(undefined)).toEqual([]);
});

test("labels: only FACT and DERIVED are fact-based", () => {
  expect(["FACT", "DERIVED", "INFERRED", "PREDICTED"].map(isFactBased)).toEqual([true, true, false, false]);
  expect(basisPoints(9375)).toBe("93.75%");
});

test("default reminder is tomorrow 09:00 local", () => {
  const d = new Date(defaultRemindAt(new Date(2026, 11, 31, 18, 30)));
  expect([d.getFullYear(), d.getMonth(), d.getDate(), d.getHours(), d.getMinutes()]).toEqual([2027, 0, 1, 9, 0]);
});
