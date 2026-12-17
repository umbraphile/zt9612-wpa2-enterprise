import csv, sys
rows = []
with open(r"C:/Users/osakadrift/wifi6-re/out/wave-a/S2/evidence/functions.tsv") as f:
    r = csv.DictReader(f, delimiter="\t")
    for row in r:
        rows.append((int(row["begin_rva"],16), int(row["end_rva"],16), int(row["unwind_rva"],16)))

for target in (0xa55be, 0xa5ee9, 0xa5000, 0xa5400, 0xa5490):
    hits = [x for x in rows if x[0] <= target < x[1]]
    print(hex(target), "->", [(hex(b),hex(e),hex(e-b),hex(u)) for b,e,u in hits])

# neighbours
for i,(b,e,u) in enumerate(rows):
    if 0xa3000 <= b <= 0xa8000:
        print(i, hex(b), hex(e), hex(e-b), hex(u))
