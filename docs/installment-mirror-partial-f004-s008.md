# [F004][S008] Installment display correction

Only suppress a category installment card when an explicitly linked, same-student course already has an installment card and the category plan has no amounts, paid dates or proofs. Populated and unrelated plans remain visible for reconciliation; never deduplicate by student name alone.

Confirmed course payment amounts count toward money received even when the tranche is not fully paid. The original expected amount, shortfall and confirmation timestamp remain visible. No financial records or PIN eligibility are mutated.

只隱藏明確關聯同一學生課程、且沒有金額／已付日期／證明的空白類別分期鏡像；保留有付款資料及無關套票。已確認部分收款計入已收，顯示原應收、差額及確認日期，不改正式交易或 PIN 資格。
