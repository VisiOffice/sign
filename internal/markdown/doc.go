// Package markdown renders CommonMark (with GFM tables) agreements to PDF and
// returns the page coordinates of inline signing fields placed by tokens.
//
// Supported field tokens:
//   - {{signature:ROLE}}
//   - {{initials:ROLE}}
//   - {{date:ROLE}}
//   - {{text:ROLE}} or {{text:ROLE:label}}
//   - {{checkbox:ROLE}}
//   - {{number:ROLE}}
//   - {{email:ROLE}}
//   - {{phone:ROLE}}
//
// An optional :label suffix is also accepted on any field kind. Explicit page
// breaks can be inserted with <!-- pagebreak -->.
package markdown
