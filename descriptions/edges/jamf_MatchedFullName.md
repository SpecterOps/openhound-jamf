## General Information

Represents an identity correlation where the Jamf computer user's full name matches or partially matches the Jamf account's full name.

The traversable `jamf_MatchedFullName` edge points from a `jamf_ComputerUser` to a `jamf_Account`.

Full names are compared as collected, with case and spacing preserved. The collector creates an edge when the names are identical or when either name begins at the first character with the entire other name followed immediately by a literal space. For example, `James Bird` matches `James Bird local account`. An added prefix such as `Dr ` or a longer surname such as `Birdington` prevents that match. Blank full names are skipped.
