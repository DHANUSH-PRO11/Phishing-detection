from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '94dfc9de24cc'
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    tables = inspector.get_table_names()

    if 'scan_records' not in tables:
        op.create_table('scan_records',
            sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
            sa.Column('scan_id', sa.String(length=36), nullable=False),
            sa.Column('url', sa.String(length=2048), nullable=False),
            sa.Column('normalized_url', sa.String(length=2048), nullable=False),
            sa.Column('domain', sa.String(length=255), nullable=False),
            sa.Column('status', sa.String(length=64), nullable=False),
            sa.Column('is_phishing', sa.Boolean(), nullable=False),
            sa.Column('is_inconclusive', sa.Boolean(), nullable=False),
            sa.Column('risk_score', sa.Integer(), nullable=False),
            sa.Column('risk_category', sa.String(length=32), nullable=False),
            sa.Column('model_probability', sa.Float(), nullable=False),
            sa.Column('model_name', sa.String(length=128), nullable=False),
            sa.Column('components_json', sa.Text(), nullable=False),
            sa.Column('explanations_json', sa.Text(), nullable=False),
            sa.Column('features_json', sa.Text(), nullable=False),
            sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
            sa.PrimaryKeyConstraint('id')
        )
        op.create_index('idx_risk_category_created', 'scan_records', ['risk_category', 'created_at'], unique=False)
        op.create_index('idx_status_created', 'scan_records', ['status', 'created_at'], unique=False)
        op.create_index(op.f('ix_scan_records_created_at'), 'scan_records', ['created_at'], unique=False)
        op.create_index(op.f('ix_scan_records_domain'), 'scan_records', ['domain'], unique=False)
        op.create_index(op.f('ix_scan_records_id'), 'scan_records', ['id'], unique=False)
        op.create_index(op.f('ix_scan_records_normalized_url'), 'scan_records', ['normalized_url'], unique=False)
        op.create_index(op.f('ix_scan_records_risk_category'), 'scan_records', ['risk_category'], unique=False)
        op.create_index(op.f('ix_scan_records_risk_score'), 'scan_records', ['risk_score'], unique=False)
        op.create_index(op.f('ix_scan_records_scan_id'), 'scan_records', ['scan_id'], unique=True)
        op.create_index(op.f('ix_scan_records_status'), 'scan_records', ['status'], unique=False)


def downgrade() -> None:
    op.drop_index(op.f('ix_scan_records_status'), table_name='scan_records')
    op.drop_index(op.f('ix_scan_records_scan_id'), table_name='scan_records')
    op.drop_index(op.f('ix_scan_records_risk_score'), table_name='scan_records')
    op.drop_index(op.f('ix_scan_records_risk_category'), table_name='scan_records')
    op.drop_index(op.f('ix_scan_records_normalized_url'), table_name='scan_records')
    op.drop_index(op.f('ix_scan_records_id'), table_name='scan_records')
    op.drop_index(op.f('ix_scan_records_domain'), table_name='scan_records')
    op.drop_index(op.f('ix_scan_records_created_at'), table_name='scan_records')
    op.drop_index('idx_status_created', table_name='scan_records')
    op.drop_index('idx_risk_category_created', table_name='scan_records')
    op.drop_table('scan_records')
