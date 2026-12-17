"""[F001][S003] Spreadsheet exports preserve Chinese and phone text without formulas."""

import csv
import io
from types import SimpleNamespace

from openpyxl import load_workbook

from app import main
from app.excel_csv_compat import excel_csv_text, csv_cell
from app.models import Student


def test_csv_bom_phone_text_and_reimport():
    """[F001][S003] Excel detects UTF-8; phone tabs survive CSV and strip on import."""
    text = excel_csv_text('full_name,phone,emergency_contact_phone,amount\r\n陳小明,+85201234567,00123456,1200\r\n')
    assert text.encode('utf-8').startswith(b'\xef\xbb\xbf')
    row = next(csv.DictReader(io.StringIO(text.lstrip('\ufeff'))))
    assert row['full_name'] == '陳小明'
    assert row['phone'] == '\t+85201234567'
    assert row['emergency_contact_phone'] == '\t00123456'
    assert row['amount'] == '1200'
    assert csv_cell(row, 'phone') == '+85201234567'
    assert excel_csv_text(text) == text


def test_student_exports_keep_chinese_and_literal_phone_cells(db_session):
    """[F001][S003] Real endpoints output a BOM CSV and string-formatted XLSX phones."""
    student = Student(full_name='陳小明', phone='+85201234567', emergency_contact_phone='00123456')
    db_session.add(student)
    db_session.commit()
    user = SimpleNamespace(role='ADMIN')
    response = main.export_students_csv(coach_id=None, db=db_session, user=user)
    assert response.body.startswith(b'\xef\xbb\xbf')
    assert '陳小明' in response.body.decode('utf-8-sig')
    response = main.export_students_xlsx(coach_id=None, db=db_session, user=user)
    sheet = load_workbook(io.BytesIO(response.body)).active
    assert sheet['A2'].value == '陳小明'
    for column, expected in [('B', '+85201234567'), ('L', '00123456')]:
        cell = sheet[f'{column}2']
        assert cell.value == expected
        assert cell.data_type == 's'
        assert cell.number_format == '@'


def test_payment_zip_contains_excel_and_only_linked_proof_files(db_session, monkeypatch, tmp_path):
    """[F004][S002] Both options share filtered rows; ZIP includes only their uploaded proofs."""
    import zipfile

    proofs = tmp_path / 'receipts'
    proofs.mkdir()
    (proofs / 'paid.pdf').write_bytes(b'payment-proof')
    (proofs / 'unrelated.pdf').write_bytes(b'unrelated')
    monkeypatch.setattr(main, 'UPLOADS_DIR', tmp_path)
    rows = [{'student_name': '陳小明', 'student_phone': '+85201234567',
        'receipt_file_path': 'receipts/paid.pdf', 'amount': 1200}]
    captured = []

    def filtered_rows(db, **kwargs):
        """[F004][S002] Capture filters without loading production records."""
        captured.append(kwargs)
        return rows

    monkeypatch.setattr(main, 'build_payment_records', filtered_rows)
    args = dict(status=None, q='陳', month=None, start_date=None, end_date=None,
        coach_id=3, sort_order='desc', db=db_session, user=SimpleNamespace(role='ADMIN'))
    excel = main.export_payment_records_xlsx(**args)
    response = main.export_payment_records_zip(**args)
    with zipfile.ZipFile(io.BytesIO(response.body)) as archive:
        assert set(archive.namelist()) == {'payment-records.xlsx', 'receipts/paid.pdf', 'README.txt'}
        assert archive.read('receipts/paid.pdf') == b'payment-proof'
        sheet = load_workbook(io.BytesIO(archive.read('payment-records.xlsx'))).active
    headers = [cell.value for cell in sheet[1]]
    phone = sheet.cell(2, headers.index('student_phone') + 1)
    assert phone.value == '+85201234567' and phone.data_type == 's' and phone.number_format == '@'
    assert load_workbook(io.BytesIO(excel.body)).active.cell(2, headers.index('student_name') + 1).value == '陳小明'
    assert all(filters['coach_id'] == 3 and filters['q'] == '陳' for filters in captured)
