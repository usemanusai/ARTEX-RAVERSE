package agent

import "testing"

// The blueprint's intent budget is opt-in: without the switch nothing changes,
// and with it an unset intent dimension takes 50,000 tokens / 10 turns.
func TestBlueprintBudgetDefaultsAreOptIn(t *testing.T) {
	clearBudgetEnv := func(t *testing.T) {
		t.Helper()
		for _, k := range []string{
			"ARTEX_TASK_BUDGET_TOKENS", "ARTEX_TASK_BUDGET_TURNS",
			"ARTEX_INTENT_BUDGET_TOKENS", "ARTEX_INTENT_BUDGET_TURNS",
			BlueprintBudgetDefaultsEnv,
		} {
			t.Setenv(k, "")
		}
	}

	t.Run("switch off keeps unlimited", func(t *testing.T) {
		clearBudgetEnv(t)
		task, intent := BudgetsFromEnv()
		if task != NewBudget(0, 0) || intent != NewBudget(0, 0) {
			t.Fatalf("task=%+v intent=%+v, want both unlimited", task, intent)
		}
	})

	t.Run("switch on applies the blueprint intent defaults", func(t *testing.T) {
		clearBudgetEnv(t)
		t.Setenv(BlueprintBudgetDefaultsEnv, "1")
		task, intent := BudgetsFromEnv()
		if intent.Tokens != BlueprintIntentBudgetTokens || intent.Turns != BlueprintIntentBudgetTurns {
			t.Fatalf("intent=%+v, want %d tokens and %d turns", intent, BlueprintIntentBudgetTokens, BlueprintIntentBudgetTurns)
		}
		if task != NewBudget(0, 0) {
			t.Errorf("task=%+v, want unlimited (the blueprint names no task default)", task)
		}
		if NewBudgetLedger(task, intent) == nil {
			t.Error("the switch produced no ledger")
		}
	})

	t.Run("explicit values win", func(t *testing.T) {
		clearBudgetEnv(t)
		t.Setenv(BlueprintBudgetDefaultsEnv, "true")
		t.Setenv("ARTEX_INTENT_BUDGET_TOKENS", "120000")
		t.Setenv("ARTEX_INTENT_BUDGET_TURNS", "25")
		_, intent := BudgetsFromEnv()
		if intent.Tokens != 120_000 || intent.Turns != 25 {
			t.Fatalf("intent=%+v, want the explicit 120000/25", intent)
		}
	})

	t.Run("explicit zero still means unlimited", func(t *testing.T) {
		clearBudgetEnv(t)
		t.Setenv(BlueprintBudgetDefaultsEnv, "on")
		t.Setenv("ARTEX_INTENT_BUDGET_TOKENS", "0")
		t.Setenv("ARTEX_INTENT_BUDGET_TURNS", "0")
		_, intent := BudgetsFromEnv()
		if intent != NewBudget(0, 0) {
			t.Fatalf("intent=%+v, want unlimited for an explicit 0", intent)
		}
	})

	t.Run("one dimension unset takes only that default", func(t *testing.T) {
		clearBudgetEnv(t)
		t.Setenv(BlueprintBudgetDefaultsEnv, "yes")
		t.Setenv("ARTEX_INTENT_BUDGET_TOKENS", "90000")
		_, intent := BudgetsFromEnv()
		if intent.Tokens != 90_000 || intent.Turns != BlueprintIntentBudgetTurns {
			t.Fatalf("intent=%+v, want 90000 tokens and the blueprint's %d turns", intent, BlueprintIntentBudgetTurns)
		}
	})

	t.Run("invalid value counts as unset", func(t *testing.T) {
		clearBudgetEnv(t)
		t.Setenv(BlueprintBudgetDefaultsEnv, "1")
		t.Setenv("ARTEX_INTENT_BUDGET_TOKENS", "lots")
		_, intent := BudgetsFromEnv()
		if intent.Tokens != BlueprintIntentBudgetTokens {
			t.Fatalf("intent=%+v, want the blueprint default for an invalid value", intent)
		}
	})

	t.Run("switch accepts only an affirmative value", func(t *testing.T) {
		for _, v := range []string{"0", "false", "off", "no", "maybe", ""} {
			clearBudgetEnv(t)
			t.Setenv(BlueprintBudgetDefaultsEnv, v)
			if _, intent := BudgetsFromEnv(); intent != NewBudget(0, 0) {
				t.Errorf("%s=%q applied the blueprint defaults", BlueprintBudgetDefaultsEnv, v)
			}
		}
	})
}
