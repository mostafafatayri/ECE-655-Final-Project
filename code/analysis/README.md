# code/analysis/

Statistics, tables and figures built from the parsed CSVs.

| File | Purpose |
| --- | --- |
| `analysis.py` | Produces tables T1 to T4 and figures F1 and F2 from the parsed CSVs. It never invents data and leaves empty cells for missing measurements |
| `sensitivity.py` | Changes only the R4 request window on a fixed synthetic capture and counts alerts |
| `analysis.ipynb` | Notebook walkthrough of the same pipeline |
| `demo/` | **Synthetic** fixtures (including mock E4 and E5 rows). Not lab measurements |

## Usage

```bash
cd code
python -m analysis.analysis ../data/parsed --out ../data/results
```

The notebook reads `analysis/demo/parsed` (synthetic) by default. For the real results, change its `parsed` path to `../data/parsed`.

## Methods

- Detection rates: Wilson 95% intervals.
- Latency: median and 95th percentile over detected trials only (linear-interpolation p95; with n = 5, p95 is not a confidence bound).
- CPU and memory (E4): samples averaged within each repetition, then a t interval across repetitions. No real E4 data exists.
- `scapy` counts any R1 to R5 alert; `scapy_confirmed` counts R1 or R2 alerts with `verified: true`.
- Overlapping confidence intervals are not a hypothesis test.
- n = 5 per cell (planned 30).

The generated `E4_*.csv` and `E5_service.csv` outputs are empty for the real data and are not reported.
