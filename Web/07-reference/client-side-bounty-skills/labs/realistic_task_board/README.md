# Daymark task board

A small task board built with plain HTML, CSS, and JavaScript. It has sample tasks, three status columns, search and due date filters, and a task editor. Changes are saved in this browser's `localStorage`.

## Run locally

From this directory, start any static file server. For example:

```sh
python3 -m http.server 8000
```

Open <http://localhost:8000/>. There is no build step or backend.

## Sharing tasks

Use **Share** on a card or **Copy link** in its editor. The link includes a snapshot of that task, so it can open in another browser. If that browser already has a task with the same ID, the link opens its local copy; otherwise, it shows the snapshot with an **Add to my board** button. Task text is part of the URL, so share links only with people who should see that task.
