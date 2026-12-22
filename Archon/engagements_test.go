package main

import "testing"

func TestEngagementCRUDAndDefaultBackfill(t *testing.T) {
	db, cleanup := newTestDB(t)
	defer cleanup()
	var n int
	if err := db.db.QueryRow(`SELECT COUNT(*) FROM engagements WHERE id='default'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("default engagement missing: n=%d err=%v", n, err)
	}
	if err := db.CreateOperator("eng-op-1", "eng-user-1", "CorrectHorseBattery1!", "operator", "eng@example.invalid"); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateEngagement("Red Team", "red-team", "Acme", "active", "eng-op-1"); err != nil {
		t.Fatal(err)
	}
	if err := db.SetEngagementMembers("red-team", []string{"eng-op-1"}); err != nil {
		t.Fatal(err)
	}
	if !db.IsEngagementMember("red-team", "eng-op-1") {
		t.Fatal("member missing")
	}
	e, err := db.GetEngagement("red-team")
	if err != nil || e.Code != "red-team" || e.Name != "Red Team" || e.Client != "Acme" {
		t.Fatalf("unexpected engagement: %+v %v", e, err)
	}
	if err := db.UpdateEngagement("red-team", "Updated", "Client B", "paused"); err != nil {
		t.Fatal(err)
	}
	e, err = db.GetEngagement("red-team")
	if err != nil || e.Name != "Updated" || e.Status != "paused" {
		t.Fatalf("update failed: %+v %v", e, err)
	}
	got, err := db.ListEngagementsForOperator("eng-op-1", false)
	if err != nil || len(got) != 1 || got[0].ID != "red-team" {
		t.Fatalf("scoped list=%+v err=%v", got, err)
	}
	if err := db.DeleteEngagement("red-team"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.GetEngagement("red-team"); err == nil {
		t.Fatal("deleted engagement still exists")
	}
}

func TestEngagementCodeValidationAndDuplicate(t *testing.T) {
	db, cleanup := newTestDB(t)
	defer cleanup()
	if err := db.CreateEngagement("Test", "bad/code", "", "active", "system"); err == nil {
		t.Fatal("invalid code accepted")
	}
	if err := db.CreateEngagement("Test", "unique", "", "active", "system"); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateEngagement("Again", "unique", "", "active", "system"); err == nil {
		t.Fatal("duplicate code accepted")
	}
}
