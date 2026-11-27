package model

import (
	"context"
	"errors"
	"fmt"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var ErrModerationSchemaNotReady = errors.New("moderation database schema is not ready")

func moderationSchemaModels() []any {
	return []any{
		&ContentModerationAudit{},
		&ContentModerationAuditDetail{},
		&ContentModerationRiskEntry{},
		&ContentModerationIncident{},
		&ContentModerationSuspension{},
		&PromptGuardJob{},
		&PromptGuardQueueGate{},
	}
}

func CheckModerationDatabaseSchema(ctx context.Context) error {
	if DB == nil {
		return ErrModerationSchemaNotReady
	}
	database := moderationAuditDB(ctx)
	for _, definition := range moderationSchemaModels() {
		statement := &gorm.Statement{DB: database}
		if err := statement.Parse(definition); err != nil {
			return fmt.Errorf("%w: %w", ErrModerationSchemaNotReady, err)
		}
		columns := make([]clause.Column, 0, len(statement.Schema.DBNames))
		for _, name := range statement.Schema.DBNames {
			columns = append(columns, clause.Column{Table: clause.CurrentTable, Name: name})
		}
		rows, err := database.Model(definition).Clauses(clause.Select{Columns: columns}).Limit(0).Rows()
		if err == nil {
			err = rows.Close()
		}
		if err != nil {
			return fmt.Errorf("%w (migrate the master first): %s: %w", ErrModerationSchemaNotReady, statement.Schema.Table, err)
		}
	}
	return nil
}
