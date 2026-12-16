"""[F005][S004] Recover historical template inputs and retry failed notifications once."""

import re
from datetime import datetime

from fastapi import HTTPException
from sqlalchemy import update
from sqlalchemy.exc import IntegrityError

from .models import WhatsAppDispatch, WhatsAppLog
from .whatsapp_business import get_whatsapp_client, normalize_whatsapp_phone, resolve_meta_template


def recover_payload(message: str, student_name: str) -> dict:
    """[F005][S004] Recover only known historical formats; never recalculate account facts."""
    body = re.sub(r"^\[send_failed:[^\]]*\]\s*", "", message, count=1)
    ctx = {"student_name": student_name, "installment_notes": "請向教練查詢"}
    labels = {
        "課程": "course_title", "課堂 PIN": "pin", "課程開始日期": "next_lesson_date",
        "已上堂數": "lessons_attended", "餘下堂數": "lessons_remaining",
        "付款狀態": "payment_status", "付款記錄金額": "amount_paid",
        "課程總額": "total_amount", "尚欠": "amount_owing",
        "簽到時間（香港）": "checkin_time", "本課程剩餘堂數": "lessons_remaining",
        "本課程已上": "lessons_attended", "已取消": "lesson_datetime",
        "上堂時間": "next_lesson_date", "教練": "coach_name",
    }
    for line in body.splitlines():
        match = re.match(r"^(.+?)\s*[:：]\s*(.*)$", line)
        if match and match[1].strip() in labels:
            ctx[labels[match[1].strip()]] = match[2].strip()
    contact = re.search(r"^(?:學生：)?(.+)（([^（）]+)）(?:已成功簽到。)?$", body, re.M)
    if contact:
        ctx.update(student_name=contact[1], student_phone=contact[2])
    if body.startswith("【Zomate 簽到確認】"):
        key = "checkin_student"
        packages = re.findall(r"^· (.+)：剩 (.+) 堂$", body, re.M)
        if not packages and "（未有可扣堂 package）" not in body:
            raise ValueError("無法還原原有 package 堂數，請人工核對。")
        compact = "；".join(f"{title} 剩{count}堂" for title, count in packages) or "—"
        remaining = ctx.get("lessons_remaining", "")
        if " 堂；" in remaining:
            compact += f"；{ctx.get('course_title', '')}：{remaining.split(' 堂；', 1)[1]}"
        ctx.update(lesson_balance=compact, package_remaining=compact)
    elif body.startswith("【Zomate 教練簽到通知】"):
        key = "checkin_coach"
        ctx["lesson_balance"] = ctx.get("lessons_remaining", "")
        ctx["lessons_attended"] = ctx.get("lessons_attended", "").removesuffix(" 堂")
    elif body.startswith("【Zomate Fitness】取消課堂確認："):
        key = "booking_cancelled"
        ctx["course_title"] = body.splitlines()[0].split("：", 1)[1]
    elif "【Zomate 開課／付款通知】" in body:
        key = "payment_coach"
        ctx["course_title"] = body.split("【Zomate 開課／付款通知】", 1)[1].splitlines()[0]
    elif body.startswith("【Zomate 開課】"):
        key = "schedule_booking_coach"
        ctx["course_title"] = body.splitlines()[0].split("】", 1)[1]
    elif body.startswith(("收據／付款待確認", "收據已上傳（分期）", "收據已上傳（全數付款）")):
        key = ("payment_student_pending" if body.startswith("收據／") else
               "payment_student_installment" if body.startswith("收據已上傳（分期）") else "payment_student_full")
        ctx["course_title"] = body.split("【Zomate 開課】", 1)[1].splitlines()[0]
    else:
        raise ValueError("此舊訊息格式無法安全還原 Meta 模板。")
    ctx["checked_in_at"] = ctx.get("checkin_time", "")
    meta = resolve_meta_template(key)
    if not meta:
        raise ValueError("未設定此訊息的 Meta 模板。")
    missing = [name for name in meta["body_params"] if not ctx.get(name)]
    if missing:
        raise ValueError("舊訊息缺少模板參數：" + ", ".join(missing))
    return {"name": meta["name"], "language": meta["language"],
            "parameters": [ctx[name] for name in meta["body_params"]]}


def retry_log(db, log_id: int, username: str) -> dict:
    """[F005][S004] Commit a claim before provider I/O; uncertain sends remain locked."""
    log = db.get(WhatsAppLog, log_id)
    if log is None:
        raise HTTPException(404, "訊息不存在。")
    if not log.message.startswith("[send_failed:"):
        raise HTTPException(409, "只可重送發送失敗的訊息。")
    student = log.student
    if (normalize_whatsapp_phone(log.recipient) == normalize_whatsapp_phone(student.phone)
            and not student.whatsapp_reminder_opt_in):
        raise HTTPException(409, "學生已關閉 WhatsApp 通知。")
    client = get_whatsapp_client()
    if not client.enabled or not client.configured:
        raise HTTPException(409, "WhatsApp 尚未啟用或憑證未齊。")
    dispatch = db.get(WhatsAppDispatch, log.id)
    if dispatch is None:
        dispatch = WhatsAppDispatch(log_id=log.id, retry_state="ready", retry_count=0)
        db.add(dispatch)
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
        dispatch = db.get(WhatsAppDispatch, log.id)
    try:
        payload = dispatch.payload or recover_payload(log.message, student.full_name)
    except (ValueError, IndexError) as exc:
        raise HTTPException(409, str(exc)) from exc
    claimed = db.execute(update(WhatsAppDispatch).where(
        WhatsAppDispatch.log_id == log.id,
        WhatsAppDispatch.retry_state.in_(["ready", "failed"]),
    ).values(retry_state="sending", payload=payload, retried_by=username,
             retried_at=datetime.utcnow(), retry_count=WhatsAppDispatch.retry_count + 1))
    db.commit()
    if claimed.rowcount != 1:
        raise HTTPException(409, "此訊息已重送或正在處理；請勿重複發送。")
    result = client.send_template(log.recipient, payload["name"],
                                  language_code=payload["language"], body_parameters=payload["parameters"])
    # [F005][S004] Transport failures may have reached Meta; do not unlock those for retry.
    accepted = bool(result.ok and not result.dry_run and result.message_id)
    error = result.error or (None if accepted else "未取得 Meta 接受確認，請人工核對。")
    uncertain = not accepted and (result.uncertain or "未取得" in (error or ""))
    db.execute(update(WhatsAppDispatch).where(WhatsAppDispatch.log_id == log.id).values(
        retry_state="accepted" if accepted else "uncertain" if uncertain else "failed",
        message_id=result.message_id, last_error=error))
    db.commit()
    return {"ok": accepted, "message_id": result.message_id, "error": error,
            "retry_state": "accepted" if accepted else "uncertain" if uncertain else "failed"}
